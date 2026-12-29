//! End-to-end HTTP + Node test verifying native single-seal `POST /v1/capsules/{id}/fork-many`
//! (`count = 8`): idempotent replay across lost client ACK, parameter-mismatch `409 Conflict`,
//! parent release + `KaryonNode` restart recovery, and independent child isolation (Ticket 02).

#[path = "../../karyon-control/tests/support/karyon_binary.rs"]
mod karyon_binary;

use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{
    AcquireApiResponse, ControlService, StateEngine, build_http_router,
};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::KaryonNode;
use karyon_oci::{CasImageStore, CountingFakeRegistry, FetchedImage, FetchedLayer, WhiteoutMode};
use karyon_schema::{
    CapsuleId, CapsuleSpec, ForkManyOutcome, ForkManyRequestParams, Namespace, NodeId, SystemClock,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn build_image_store(root: &Path) -> Arc<CasImageStore> {
    let mut reg = CountingFakeRegistry::empty();
    let layer = karyon_oci::build_tar_with_entries(&[
        ("etc/os-release", b"NAME=KaryonForkMany\n".as_slice()),
        ("workspace/seed.txt", b"seed-v0".as_slice()),
    ]);
    let digest = karyon_oci::sha256_digest(&layer);
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/bin:/bin".into());
    reg.insert_image(
        "karyon/fm:1",
        FetchedImage {
            manifest_digest: "sha256:fm-1".into(),
            layers_bottom_first: vec![FetchedLayer {
                digest,
                tar_bytes: layer,
            }],
            image_env: env,
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    Arc::new(
        CasImageStore::new_with_mode(
            root.join("oci"),
            128 * 1024 * 1024,
            vec![],
            Arc::new(reg),
            WhiteoutMode::SidecarForTest,
        )
        .expect("oci"),
    )
}

async fn start_node(
    root: &Path,
    signer: CapsuleTokenSigner,
    image_store: Arc<CasImageStore>,
    control: &Arc<ControlService>,
    detached: bool,
) -> (Arc<KaryonNode>, tokio::task::JoinHandle<()>) {
    start_test_node(root, signer, image_store, control, detached, false).await
}

async fn start_test_node(
    root: &Path,
    signer: CapsuleTokenSigner,
    image_store: Arc<CasImageStore>,
    control: &Arc<ControlService>,
    detached: bool,
    use_runtime: bool,
) -> (Arc<KaryonNode>, tokio::task::JoinHandle<()>) {
    let journal =
        Arc::new(NodeOperationalJournal::open(&root.join("node-journal.sqlite")).expect("journal"));
    #[cfg(target_os = "linux")]
    let substrate: Arc<dyn Substrate> = {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } == 0 {
            Arc::new(
                karyon_substrate::LinuxNamespaceAdapter::new_with_init_binary(
                    root.join("substrate"),
                    journal.clone(),
                    karyon_substrate::QuotaBackingMode::DirectoryTracked,
                    karyon_substrate::DEFAULT_CGROUP_SLICE,
                    Some(karyon_binary::karyon_binary()),
                )
                .expect("linux adapter"),
            )
        } else {
            Arc::new(FakeMemorySubstrate::new(root.join("substrate"), journal.clone()).expect("fake"))
        }
    };
    #[cfg(not(target_os = "linux"))]
    let substrate: Arc<dyn Substrate> =
        Arc::new(FakeMemorySubstrate::new(root.join("substrate"), journal.clone()).expect("fake"));

    let broker_dir = if use_runtime { "run/capsules" } else { "run/broker" };
    let broker = Arc::new(CapsuleBrokerRegistry::new(signer, root.join(broker_dir)).expect("broker"));
    let hub = if use_runtime {
        KaryonNode::production_hub(root).expect("production Hub")
    } else {
        Arc::new(CapsuleHubRegistry::new(root.join("run/hub")).expect("hub"))
    };
    let node = KaryonNode::new(
        NodeId::new("node-fm"),
        root.join("runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        None,
    )
    .expect("node");
    if use_runtime {
        node.start_runtime(root, [73; 32]).await.expect("lease fencer, network, Broker, quota");
    }
    if detached {
        node.enable_detached_shims(karyon_node::DetachedShimRuntimeConfig {
            shim_bin: karyon_binary::karyon_binary(),
            drivers_root: root.join("drivers"),
            custom_manifest_dir: None,
        });
    }
    let unresolved = node.recover_from_journal().await.expect("recover");

    let (tx_c2n, rx_c2n) = tokio::sync::mpsc::unbounded_channel();
    let (tx_n2c, rx_n2c) = tokio::sync::mpsc::unbounded_channel();
    let epoch = control
        .attach_node(
            node.node_id().clone(),
            node.instance_id().to_owned(),
            tx_c2n,
            rx_n2c,
        )
        .expect("attach");
    let handle = node.spawn_control_loop(tx_n2c, rx_c2n, unresolved);
    assert!(control.wait_for_node(node.node_id(), Duration::from_secs(2)).await);
    if use_runtime {
        tokio::time::timeout(Duration::from_secs(5), async {
            while node.journal().runtime_lease().unwrap().is_none_or(|(e, _)| e != epoch) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.expect("current lease");
    }
    if node.journal().pending_fork_many().unwrap().is_empty() {
        let ready = node.journal().load_capsules().unwrap().into_iter()
            .filter(|r| r.lifecycle == karyon_schema::CapsuleLifecycle::Ready).collect::<Vec<_>>();
        tokio::time::timeout(Duration::from_secs(5), async {
            while ready.iter().any(|r| control.engine().workspace_confirmation_pending(&r.capsule_id).unwrap()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("durable Ready confirmations after registration");
    }
    (node, handle)
}

#[tokio::test]
async fn fork_many_8_replays_idempotently_across_lost_ack_and_node_restart() {
    #[cfg(target_os = "linux")]
    let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir");
    #[cfg(not(target_os = "linux"))]
    let tmp = tempfile::tempdir().expect("tempdir");

    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).expect("db"));
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let image_store = build_image_store(root);

    let (node, node_loop) = start_node(root, signer.clone(), image_store.clone(), &control, false).await;

    let router = build_http_router(control.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Acquire parent & write pre-fork file
    let mut spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    spec.namespace = Namespace::new("fm-ns");
    let acq: AcquireApiResponse = client
        .post(format!("{base}/v1/capsules"))
        .header("X-Karyon-Namespace", "fm-ns")
        .json(&spec)
        .send()
        .await
        .expect("acquire")
        .json()
        .await
        .expect("json");
    let parent_id = acq.record.capsule_id.clone();
    let parent_pool = acq.record.budget_pool_id.clone();

    let turn_resp = client
        .post(format!("{base}/v1/capsules/{}/turns", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .json(&serde_json::json!({
            "prompt": "prepare-pre-fork",
            "writeFilePath": "pre.txt",
            "writeFileContent": "before-fork-many-8",
        }))
        .send()
        .await
        .expect("turn");
    assert_eq!(turn_resp.status(), reqwest::StatusCode::OK);

    // 2. Inject lost client ACK on first `fork-many(8)` request -> returns 503!
    control
        .faults()
        .drop_first_client_ack
        .store(true, Ordering::SeqCst);
    let lost_resp = client
        .post(format!("{base}/v1/capsules/{}/fork-many", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .header("Idempotency-Key", "fm-batch-key-1")
        .json(&ForkManyRequestParams {
            parent_id: parent_id.clone(),
            count: 8,
            timeout_ms: 5_000,
            label: Some("best-of-8".into()),
        })
        .send()
        .await
        .expect("lost fork-many");
    assert_eq!(lost_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    // 3. Retry exact same `Idempotency-Key` -> returns 200 OK with exact 8 committed children!
    let ok_resp = client
        .post(format!("{base}/v1/capsules/{}/fork-many", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .header("Idempotency-Key", "fm-batch-key-1")
        .json(&ForkManyRequestParams {
            parent_id: parent_id.clone(),
            count: 8,
            timeout_ms: 5_000,
            label: Some("best-of-8".into()),
        })
        .send()
        .await
        .expect("retry fork-many");
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let outcome: ForkManyOutcome = ok_resp.json().await.expect("parse ForkManyOutcome");
    assert_eq!(outcome.children.len(), 8);
    assert_eq!(outcome.budget_pool_id, parent_pool);

    let child_ids: Vec<CapsuleId> = outcome.children.iter().map(|c| c.child_id.clone()).collect();
    let unique: HashSet<_> = child_ids.iter().collect();
    assert_eq!(unique.len(), 8, "all 8 children MUST have distinct CapsuleIds");
    for c in &outcome.children {
        assert_eq!(c.budget_pool_id, parent_pool);
        assert!(c.ready);
    }

    // 4. Same Idempotency-Key with DIFFERENT count -> 409 Conflict!
    let conflict_resp = client
        .post(format!("{base}/v1/capsules/{}/fork-many", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .header("Idempotency-Key", "fm-batch-key-1")
        .json(&ForkManyRequestParams {
            parent_id: parent_id.clone(),
            count: 4,
            timeout_ms: 5_000,
            label: Some("best-of-8".into()),
        })
        .send()
        .await
        .expect("conflict fork-many");
    assert_eq!(conflict_resp.status(), reqwest::StatusCode::CONFLICT);

    // 5. Independently advance all 8 children, release parent, and RESTART KaryonNode!
    for (i, cid) in child_ids.iter().enumerate() {
        let r = client
            .post(format!("{base}/v1/capsules/{}/turns", cid.0))
            .header("X-Karyon-Namespace", "fm-ns")
            .json(&serde_json::json!({
                "prompt": format!("candidate-{i}"),
                "writeFilePath": "cand.txt",
                "writeFileContent": format!("answer-{i}"),
            }))
            .send()
            .await
            .expect("child turn");
        assert_eq!(r.status(), reqwest::StatusCode::OK);
    }

    let rel_p = client
        .post(format!("{base}/v1/capsules/{}/release", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .send()
        .await
        .expect("release parent");
    assert_eq!(rel_p.status(), reqwest::StatusCode::OK);

    // Restart Node from disk journal and reconnect!
    node_loop.abort();
    node.stop_for_restart().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_node2, node_loop2) = start_node(root, signer, image_store, &control, false).await;

    // 6. Replay `fork-many(8)` AFTER parent release & Node restart -> EXACT SAME 8 CapsuleIds!
    let post_restart: ForkManyOutcome = client
        .post(format!("{base}/v1/capsules/{}/fork-many", parent_id.0))
        .header("X-Karyon-Namespace", "fm-ns")
        .header("Idempotency-Key", "fm-batch-key-1")
        .json(&ForkManyRequestParams {
            parent_id: parent_id.clone(),
            count: 8,
            timeout_ms: 5_000,
            label: Some("best-of-8".into()),
        })
        .send()
        .await
        .expect("post restart replay")
        .json()
        .await
        .expect("json");
    let replayed_ids: Vec<CapsuleId> = post_restart
        .children
        .iter()
        .map(|c| c.child_id.clone())
        .collect();
    assert_eq!(replayed_ids, child_ids);

    // Verify every single child survived parent release + Node restart with isolated files!
    for (i, cid) in child_ids.iter().enumerate() {
        let pre = client
            .get(format!("{base}/v1/capsules/{}/files?path=pre.txt", cid.0))
            .header("X-Karyon-Namespace", "fm-ns")
            .send()
            .await
            .expect("read pre")
            .text()
            .await
            .unwrap();
        let cand = client
            .get(format!("{base}/v1/capsules/{}/files?path=cand.txt", cid.0))
            .header("X-Karyon-Namespace", "fm-ns")
            .send()
            .await
            .expect("read cand")
            .text()
            .await
            .unwrap();
        assert_eq!(pre, "before-fork-many-8");
        assert_eq!(cand, format!("answer-{i}"));

        let _ = client
            .post(format!("{base}/v1/capsules/{}/release", cid.0))
            .header("X-Karyon-Namespace", "fm-ns")
            .send()
            .await
            .expect("release child");
    }

    node_loop2.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_capsule_and_forks_keep_original_image_driver_and_policy() {
    let temp = tempfile::tempdir_in("/var/tmp").expect("temporary ext4");
    let root = temp.path();
    let engine = Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).expect("engine"));
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let images = build_image_store(root);
    let (first, loop1) = start_node(root, signer.clone(), images.clone(), &control, true).await;
    let mut spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    spec.namespace = Namespace::new("restart");
    spec.agent.driver = "codex".to_owned();
    spec.agent.model = Some("restart-model".into());
    spec.agent.args = vec!["--verbose".into()];
    spec.env.insert("RESTORE_MARK".into(), "exact".into());
    let parent = control.acquire_capsule(spec.clone()).await.expect("Acquire").record.capsule_id;
    let shim = first.capsule_shim(&parent).await.expect("live CapsuleShim");
    let before = shim.verify_shim_sock().await.expect("original status");
    // Exercise reconstruction from the journal even when the old detached process has exited.
    shim.detached_client().expect("detached").shutdown().await.expect("stop shim");
    tokio::time::timeout(Duration::from_secs(3), async {
        while shim.verify_shim_sock().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("original shim exited");
    loop1.abort();
    let _ = loop1.await;
    first.stop_for_restart().await;
    let (node, loop2) = start_node(root, signer, images, &control, true).await;
    let after = node.capsule_shim(&parent).await.expect("recovered CapsuleShim")
        .verify_shim_sock().await.expect("replacement status");
    let fork = control.fork_many(
        karyon_schema::ForkKey::new(spec.namespace.clone(), "recovered-parent"),
        ForkManyRequestParams { parent_id: parent.clone(), count: 2, timeout_ms: 5000, label: None },
    ).await.expect("Fork recovered parent");
    let mut child_specs = Vec::new();
    for child in fork.children {
        child_specs.push(node.journal().runtime_spec(&child.child_id).expect("read exact child spec"));
        control.release_capsule(&child.child_id, &spec.namespace).await.expect("release child");
    }
    control.release_capsule(&parent, &spec.namespace).await.expect("release parent");
    loop2.abort();
    assert_ne!(before.shim_instance_id, after.shim_instance_id);
    assert_eq!(after.driver_name.as_deref(), Some("codex"));
    assert_eq!(child_specs, vec![Some(spec.clone()), Some(spec)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_activation_recovers_original_children_after_node_restart() {
    #[cfg(target_os = "linux")]
    let temp = tempfile::tempdir_in("/var/tmp").unwrap();
    #[cfg(not(target_os = "linux"))]
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let signer = CapsuleTokenSigner::generate();
    let engine = Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let control = ControlService::new(engine, signer.clone());
    let images = build_image_store(root);
    let (node, first_loop) = start_node(root, signer.clone(), images.clone(), &control, false).await;
    let mut spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    spec.namespace = Namespace::new("batch-recovery");
    let parent = control.acquire_capsule(spec.clone()).await.unwrap().record.capsule_id;
    control.write_file(&parent, "seed".into(), b"original".to_vec()).await.unwrap();
    let key = karyon_schema::ForkKey::new(spec.namespace.clone(), "partial");
    let params = ForkManyRequestParams { parent_id: parent.clone(), count: 3, timeout_ms: 5000, label: None };
    node.faults().fail_fork_many_child.store(2,Ordering::SeqCst);
    assert!(control.fork_many(key.clone(),params.clone()).await.is_err());
    let (batch, phase) = node.journal().fork_many_batch(&key).unwrap().unwrap();
    assert_eq!(phase, karyon_substrate::ForkManyPhase::Prepared);
    let ids = batch.receipt.child_ids;
    assert_eq!(node.journal().get_capsule(&ids[0]).unwrap().unwrap().lifecycle, karyon_schema::CapsuleLifecycle::Ready);
    assert_eq!(node.journal().get_capsule(&ids[1]).unwrap().unwrap().lifecycle, karyon_schema::CapsuleLifecycle::Recovering);
    let disk_id = node.instance_id().to_owned();
    first_loop.abort();
    let _ = first_loop.await;
    node.stop_for_restart().await;

    let (restored, second_loop) = start_node(root, signer, images, &control, false).await;
    assert_eq!(restored.instance_id(), disk_id);
    let outcome = control.fork_many(key.clone(),params).await.unwrap();
    assert_eq!(outcome.children.iter().map(|child| &child.child_id).collect::<Vec<_>>(), ids.iter().collect::<Vec<_>>());
    assert_eq!(restored.journal().fork_many_batch(&key).unwrap().unwrap().1, karyon_substrate::ForkManyPhase::Ready);
    for child in &outcome.children {
        assert!(child.ready);
        assert_eq!(control.read_file(&child.child_id, "seed".into()).await.unwrap(), b"original");
        assert_eq!(restored.journal().runtime_spec(&child.child_id).unwrap(), Some(spec.clone()));
        control.release_capsule(&child.child_id,&spec.namespace).await.unwrap();
    }
    control.release_capsule(&parent,&spec.namespace).await.unwrap();
    second_loop.abort();
}

#[test]
fn execution_disk_id_survives_reopen_and_distinguishes_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.db");
    let id = NodeOperationalJournal::open(&first).unwrap().execution_disk_id().unwrap();
    assert!(id.starts_with("disk_v1_"));
    assert_eq!(NodeOperationalJournal::open(&first).unwrap().execution_disk_id().unwrap(), id);
    assert_ne!(NodeOperationalJournal::open(&temp.path().join("second.db")).unwrap().execution_disk_id().unwrap(), id);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_lease_recovers_partial_committed_batch_without_reusing_old_processes() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires a privileged Linux qualification runner");
    let temp = tempfile::tempdir_in("/var/tmp").unwrap();
    let root = temp.path();
    let engine = Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine.clone(), signer.clone());
    let images = build_image_store(root);
    let (first, connection) = start_test_node(root, signer.clone(), images.clone(), &control, true, true).await;
    let mut spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    spec.namespace = Namespace::new("fenced-batch");
    let parent = control.acquire_capsule(spec.clone()).await.unwrap().record.capsule_id;
    control.write_file(&parent, "seed".into(), b"before-fence".to_vec()).await.unwrap();
    let key = karyon_schema::ForkKey::new(spec.namespace.clone(), "fenced-partial");
    let params = ForkManyRequestParams { parent_id: parent.clone(), count: 3, timeout_ms: 5000, label: None };
    first.faults().fail_fork_many_child.store(2, Ordering::SeqCst);
    assert!(control.fork_many(key.clone(), params.clone()).await.is_err());
    let (batch, phase) = first.journal().fork_many_batch(&key).unwrap().unwrap();
    assert_eq!(phase, karyon_substrate::ForkManyPhase::Prepared);
    let ids = batch.receipt.child_ids;
    let mut old_shims = Vec::new();
    for id in [&parent, &ids[0]] {
        old_shims.push(first.capsule_shim(id).await.unwrap().verify_shim_sock().await.unwrap());
    }
    let deadline = first.journal().runtime_lease().unwrap().unwrap().1;
    connection.abort();
    let _ = connection.await;
    first.stop_for_restart().await;
    drop(first);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    tokio::time::sleep(Duration::from_millis((deadline - now + 300).max(0) as u64)).await;
    let (restored, connection) = start_test_node(root, signer, images, &control, true, true).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while restored.journal().fork_many_batch(&key).unwrap().unwrap().1 != karyon_substrate::ForkManyPhase::Ready
            || engine.workspace_confirmation_pending(&parent).unwrap()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("authoritative batch decision and complete activation");
    let replay = control.fork_many(key, params).await.unwrap();
    assert_eq!(replay.children.iter().map(|c| &c.child_id).collect::<Vec<_>>(), ids.iter().collect::<Vec<_>>());
    for (id, old) in [&parent, &ids[0]].into_iter().zip(old_shims) {
        let current = restored.capsule_shim(id).await.unwrap().verify_shim_sock().await.unwrap();
        assert_ne!(current.shim_instance_id, old.shim_instance_id);
        assert!(!Path::new(&format!("/proc/{}", old.pid)).exists(), "old shim still alive");
    }
    for id in std::iter::once(&parent).chain(&ids) {
        assert_eq!(control.read_file(id, "seed".into()).await.unwrap(), b"before-fence");
        control.release_capsule(id, &spec.namespace).await.unwrap();
    }
    connection.abort();
}

#[tokio::test]
async fn completed_batch_replay_requires_every_live_branch_after_fencing() {
    #[cfg(target_os = "linux")]
    let temp = tempfile::tempdir_in("/var/tmp").unwrap();
    #[cfg(not(target_os = "linux"))]
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let engine = Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let (node, node_loop) = start_node(root, signer, build_image_store(root), &control, false).await;
    let spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    let parent = control.acquire_capsule(spec.clone()).await.unwrap().record.capsule_id;
    let key = karyon_schema::ForkKey::new(spec.namespace.clone(), "replay-after-fencing");
    let outcome = control.fork_many(key.clone(), ForkManyRequestParams {
        parent_id: parent.clone(), count: 2, timeout_ms: 5000, label: None,
    }).await.unwrap();
    let (batch, phase) = node.journal().fork_many_batch(&key).unwrap().unwrap();
    assert_eq!(phase, karyon_substrate::ForkManyPhase::Ready);
    let frame = karyon_schema::ControlToNodeFrame::ForkManyDecision {
        fork_key: key.clone(), parent_id: parent.clone(), parent_epoch: batch.receipt.parent_epoch,
        committed: true, child_ids: batch.receipt.child_ids.clone(), child_epochs: batch.child_epochs,
        child_tokens: Vec::new(), error_reason: None, disk_recovery: None,
    };
    let (to_node, incoming) = tokio::sync::mpsc::unbounded_channel();
    let (outgoing, mut from_node) = tokio::sync::mpsc::unbounded_channel();
    let replay_loop = node.spawn_control_loop(outgoing, incoming, Vec::new());
    to_node.send(frame.clone()).unwrap();
    assert!(matches!(tokio::time::timeout(Duration::from_secs(5), from_node.recv()).await.unwrap(),
        Some(karyon_schema::NodeToControlFrame::ForkManyReady { fork_key, child_ids, .. })
        if fork_key == key && child_ids == batch.receipt.child_ids));
    node.journal().fence_live_capsules().unwrap();
    // Leave exactly one child fenced to verify that a live parent cannot vouch for the batch.
    node.journal().clear_runtime_fence(&parent).unwrap();
    node.journal().clear_runtime_fence(&outcome.children[0].child_id).unwrap();
    to_node.send(frame).unwrap();
    assert!(matches!(tokio::time::timeout(Duration::from_secs(5), from_node.recv()).await.unwrap(),
        Some(karyon_schema::NodeToControlFrame::ForkManyActivationFailed { fork_key, reason, .. })
        if fork_key == key && reason.contains(&outcome.children[1].child_id.0)));
    replay_loop.abort();
    for child in outcome.children {
        control.release_capsule(&child.child_id, &spec.namespace).await.unwrap();
    }
    control.release_capsule(&parent, &spec.namespace).await.unwrap();
    node_loop.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncommitted_batch_is_aborted_after_node_restart_without_allocating_children() {
    #[cfg(target_os = "linux")]
    let temp = tempfile::tempdir_in("/var/tmp").unwrap();
    #[cfg(not(target_os = "linux"))]
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let signer = CapsuleTokenSigner::generate();
    let engine = Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let control = ControlService::new(engine.clone(), signer.clone());
    let images = build_image_store(root);
    let (node, first_loop) = start_node(root, signer.clone(), images.clone(), &control, false).await;
    let spec = CapsuleSpec::minimal_for_test("karyon/fm:1");
    let parent = control.acquire_capsule(spec.clone()).await.unwrap().record.capsule_id;
    control.write_file(&parent, "before".into(), b"original".to_vec()).await.unwrap();
    let key = karyon_schema::ForkKey::new(spec.namespace.clone(), "lost-prepare");
    let params = ForkManyRequestParams {parent_id:parent.clone(), count:2, timeout_ms:5_000, label:None};
    node.faults().drop_next_fork_prepared.store(true,Ordering::SeqCst);
    let pending = tokio::spawn({
        let ctl = control.clone();
        let key = key.clone();
        let params = params.clone();
        async move { ctl.fork_many(key,params).await }
    });
    let batch = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some((batch,karyon_substrate::ForkManyPhase::Prepared)) = node.journal().fork_many_batch(&key).unwrap() {
                break batch;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("Node must persist Prepared before the interrupted reply");
    assert!(engine.query_fork_many(&key,&params.canonical_digest()).unwrap().is_none());
    pending.abort();
    let _ = pending.await;
    first_loop.abort();
    let _ = first_loop.await;
    node.stop_for_restart().await;
    let (replacement,second_loop) = start_node(root,signer,images,&control,false).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if replacement.journal().fork_many_batch(&key).unwrap().is_some_and(|(_,p)|p==karyon_substrate::ForkManyPhase::Aborted)
                && !engine.workspace_confirmation_pending(&parent).unwrap() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("Raft must resolve the orphaned precommit stage");
    assert!(matches!(control.fork_many(key,params).await,Err(karyon_control::ControlError::ForkAborted(_))));
    for child in batch.receipt.child_ids { assert!(engine.get_capsule(&child).unwrap().is_none()); }
    assert_eq!(control.read_file(&parent,"before".into()).await.unwrap(),b"original");
    control.release_capsule(&parent,&spec.namespace).await.unwrap();
    second_loop.abort();
}
