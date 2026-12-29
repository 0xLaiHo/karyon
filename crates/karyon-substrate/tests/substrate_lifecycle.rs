use karyon_oci::PreparedImage;
use karyon_schema::{
    CapsuleId, CapsuleSpec, DriverCheckpoint, Epoch, ExtraMountSpec, ForkKey,
    GcCompletionEvidence, GcPermit, Namespace, NodeId,
};
use karyon_substrate::{
    DmThinBackend, FakeMemorySubstrate, GcState, NodeOperationalJournal, StorageBackend,
    Substrate, SubstrateError, WorkspaceChangeKind,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Minimal scripted Control GC authority used in Task 3 before full `karyon-control` (Task 4B).
struct ScriptedControlGc {
    pending_forks: Mutex<HashSet<String>>,
    live_baselines: Mutex<HashSet<String>>,
    closed_generations: Mutex<HashSet<String>>,
    deletion_evidence: Mutex<HashSet<String>>,
}

impl ScriptedControlGc {
    fn new(gen_id: &str) -> Self {
        let mut pending = HashSet::new();
        pending.insert(gen_id.to_owned());
        let mut baselines = HashSet::new();
        baselines.insert(gen_id.to_owned());
        Self {
            pending_forks: Mutex::new(pending),
            live_baselines: Mutex::new(baselines),
            closed_generations: Mutex::new(HashSet::new()),
            deletion_evidence: Mutex::new(HashSet::new()),
        }
    }

    async fn resolve_pending_and_baseline(&self, gen_id: &str) {
        self.pending_forks.lock().await.remove(gen_id);
        self.live_baselines.lock().await.remove(gen_id);
    }

    async fn authorize_gc(&self, gen_id: &str) -> Result<GcPermit, String> {
        if self.pending_forks.lock().await.contains(gen_id) {
            return Err("generation still pinned by pending PrepareFork".into());
        }
        if self.live_baselines.lock().await.contains(gen_id) {
            return Err("generation still pinned by family baseline".into());
        }
        self.closed_generations.lock().await.insert(gen_id.to_owned());
        Ok(GcPermit {
            permit_id: format!("permit_{gen_id}"),
            generation_id: gen_id.to_owned(),
            node_id: NodeId::new("node-1"),
            control_epoch: Epoch(1),
            issued_at_ms: 1_000,
        })
    }

    async fn record_deletion_evidence(&self, evidence: &GcCompletionEvidence) {
        self.deletion_evidence
            .lock()
            .await
            .insert(evidence.generation_id.clone());
    }

    async fn can_reuse_storage_id(&self, gen_id: &str) -> bool {
        self.closed_generations.lock().await.contains(gen_id)
            && self.deletion_evidence.lock().await.contains(gen_id)
    }
}

fn dummy_prepared_image(dir: &std::path::Path) -> PreparedImage {
    std::fs::create_dir_all(dir.join("workspace")).unwrap();
    std::fs::write(dir.join("workspace/base.txt"), b"initial-base").unwrap();
    PreparedImage {
        manifest_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
            .into(),
        layer_digests: vec!["sha256:layer0".into()],
        lower_dirs_top_first: vec![dir.to_path_buf()],
        image_env: BTreeMap::new(),
        working_dir: Some("/workspace".into()),
    }
}

fn dummy_checkpoint(turn_seq: u64) -> DriverCheckpoint {
    DriverCheckpoint {
        driver_name: "karyon-pinned-session".into(),
        driver_version: "0.1.0-m1".into(),
        binary_version: "karyon-0.1.0".into(),
        session_format_version: "karyon.session.v1".into(),
        session_id: Some("sess_p".into()),
        turn_seq,
        workspace_digest: "sha256:abc".into(),
        checkpoint_path: Some(".karyon-state/session.json".into()),
        sessionless: false,
        saved_at_ms: 1_000,
    }
}

#[tokio::test]
async fn repeated_release_after_reopen_preserves_live_sibling_refs() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("node.sqlite");
    let journal = Arc::new(NodeOperationalJournal::open(&db).unwrap());
    let backend = FakeMemorySubstrate::new(temp.path().join("disk"), journal.clone()).unwrap();
    let image = dummy_prepared_image(&temp.path().join("image"));
    let spec = CapsuleSpec::minimal_for_test("pinned");
    let parent = backend.acquire(CapsuleId::new("parent"), &spec, &image).await.unwrap();
    let cut = backend.stage_fork(&ForkKey::new(Namespace::new("test"), "first"), &parent,
        &spec, &CapsuleId::new("child"), &dummy_checkpoint(1)).await.unwrap();
    let child = cut.child_branch;
    let shared = child.family_baseline_id.clone();
    backend.release_branch(&child).await.unwrap();
    let count = journal.get_generation(&shared).unwrap().unwrap().local_ref_count;
    assert!(count > 0);
    drop(backend);
    drop(journal);
    let reopened = NodeOperationalJournal::open(&db).unwrap();
    let replay = reopened.record_branch_released(&child.capsule_id, &[&child.generation_id, &shared]).unwrap();
    assert!(replay.is_empty());
    assert_eq!(reopened.get_generation(&shared).unwrap().unwrap().local_ref_count, count);
}

#[tokio::test]
async fn local_unpin_needs_control_authorization_and_mount_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("node.sqlite")).unwrap());
    assert_eq!(journal.durability_info().journal_mode.to_lowercase(), "wal");
    assert!(journal.durability_info().synchronous >= 2);

    let sub = FakeMemorySubstrate::new(tmp.path().join("sub"), journal.clone()).unwrap();
    let img = dummy_prepared_image(&tmp.path().join("img"));
    let spec = CapsuleSpec::minimal_for_test("test:v1");

    let parent = sub
        .acquire(CapsuleId::new("cap_parent"), &spec, &img)
        .await
        .unwrap();
    sub.write_file(&parent, "shared.txt", b"from-parent-before-fork")
        .await
        .unwrap();

    let fork_key = ForkKey::new(Namespace::new("default"), "req-gc-1");
    let branched = sub
        .stage_fork(
            &fork_key,
            &parent,
            &spec,
            &CapsuleId::new("cap_child"),
            &dummy_checkpoint(1),
        )
        .await
        .unwrap();
    let sealed_gen = branched.sealed_generation_id.clone();
    let child = karyon_substrate::CapsuleHandle {
        capsule_id: CapsuleId::new("cap_child"),
        branch: branched.child_branch.clone(),
    };
    let updated_parent = karyon_substrate::CapsuleHandle {
        capsule_id: CapsuleId::new("cap_parent"),
        branch: branched.parent_branch.clone(),
    };

    // Release parent first: child MUST still read ancestor data and sealed generation remains Active
    sub.release(&updated_parent).await.unwrap();
    assert_eq!(
        sub.read_file(&child, "shared.txt").await.unwrap(),
        b"from-parent-before-fork"
    );
    assert_eq!(
        sub.generation_gc_state(&sealed_gen).unwrap(),
        Some(GcState::Active)
    );
    assert!(sub.generation_storage_exists(&sealed_gen));

    // Release child while Control still has a pending PrepareFork / family baseline reference
    let control = ScriptedControlGc::new(&sealed_gen);
    sub.release(&child).await.unwrap();
    assert_eq!(
        sub.generation_gc_state(&sealed_gen).unwrap(),
        Some(GcState::LocallyUnpinned)
    );
    // Physical layer MUST NOT be deleted merely because local refs hit 0!
    assert!(sub.generation_storage_exists(&sealed_gen));
    assert!(control.authorize_gc(&sealed_gen).await.is_err());
    assert!(sub.generation_storage_exists(&sealed_gen));

    // Resolve pending references at Control -> authorize GC -> Node drains & deletes (idempotently)
    control.resolve_pending_and_baseline(&sealed_gen).await;
    let permit = control.authorize_gc(&sealed_gen).await.unwrap();
    assert!(!control.can_reuse_storage_id(&sealed_gen).await);

    let ev1 = Substrate::drain_and_delete_generation(&sub, &permit)
        .await
        .unwrap();
    let ev2 = Substrate::drain_and_delete_generation(&sub, &permit)
        .await
        .unwrap();
    assert_eq!(ev1.permit_id, ev2.permit_id);
    assert!(!sub.generation_storage_exists(&sealed_gen));
    assert_eq!(
        sub.generation_gc_state(&sealed_gen).unwrap(),
        Some(GcState::Deleted)
    );

    // Control accepts deletion evidence before allowing storage ID reuse
    control.record_deletion_evidence(&ev1).await;
    assert!(control.can_reuse_storage_id(&sealed_gen).await);

    // Closed generation must reject any late reference increment!
    assert!(journal.increment_generation_ref(&sealed_gen).is_err());
}

#[tokio::test]
async fn dm_thin_slot_reports_unsupported_and_writable_mount_rejects_fork_before_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let img = dummy_prepared_image(&tmp.path().join("img"));
    let spec = CapsuleSpec::minimal_for_test("test:v1");

    // Unconfigured dm-thin backend MUST explicitly report UnsupportedBackend
    let dm = DmThinBackend::unconfigured();
    assert!(matches!(
        dm.prepare_root(&CapsuleId::new("c1"), &spec, &img).await,
        Err(SubstrateError::UnsupportedBackend(_))
    ));

    // Writable external mount MUST reject Fork before mutating parent
    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("node2.sqlite")).unwrap());
    let sub = FakeMemorySubstrate::new(tmp.path().join("sub2"), journal).unwrap();
    let mut rw_spec = CapsuleSpec::minimal_for_test("test:v1");
    rw_spec.mounts.push(ExtraMountSpec {
        host_path: tmp.path().join("ext").to_string_lossy().into_owned(),
        volume_name: None,
        guest_path: "/mnt/ext-rw".into(),
        read_only: false,
        forkable_hint: true,
    });
    let parent = sub
        .acquire(CapsuleId::new("cap_rw"), &rw_spec, &img)
        .await
        .unwrap();
    let orig_gen = parent.branch.generation_id.clone();

    let res = sub
        .stage_fork(
            &ForkKey::new(Namespace::new("default"), "req-rw"),
            &parent,
            &rw_spec,
            &CapsuleId::new("cap_child_rw"),
            &dummy_checkpoint(0),
        )
        .await;
    assert!(res.is_err());
    // Parent generation must remain completely untouched
    assert_eq!(
        sub.get_branch(&parent.capsule_id)
            .await
            .unwrap()
            .generation_id,
        orig_gen
    );

    // Verify pure file-tree diff against family initial baseline without invoking git hooks
    sub.write_file(&parent, "added.rs", b"fn main() {}")
        .await
        .unwrap();
    sub.write_file(&parent, "base.txt", b"modified-base")
        .await
        .unwrap();
    let diffs = Substrate::diff_workspace(&sub, &parent).await.unwrap();
    assert!(diffs.iter().any(|d| d.rel_path == "added.rs" && d.change == WorkspaceChangeKind::Added));
    assert!(
        diffs
            .iter()
            .any(|d| d.rel_path == "base.txt" && d.change == WorkspaceChangeKind::Modified)
    );
}
