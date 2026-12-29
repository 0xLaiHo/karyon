use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{
    AcquireApiResponse, ControlError, ControlService, GovernanceProbeApiResponse, HttpAuthConfig,
    StateEngine, build_http_router_with_auth,
};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::KaryonNode;
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
use karyon_schema::{
    CapabilityGrant, CapsuleId, CapsuleLifecycle, CapsuleSpec, Epoch, ForkDecisionStatus, ForkKey,
    ForkRequestParams, GitGrantScope, GrantScope, Namespace, NodeId, SystemClock,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(target_os = "linux")]
use karyon_substrate::{LinuxNamespaceAdapter, QuotaBackingMode};

fn test_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    {
        tempfile::tempdir_in("/var/tmp").unwrap()
    }
    #[cfg(not(target_os = "linux"))]
    {
        tempfile::tempdir().unwrap()
    }
}

fn make_image_store(root: &Path) -> Arc<CasImageStore> {
    let mode = {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: geteuid has no invariants.
            if unsafe { libc::geteuid() } == 0 {
                WhiteoutMode::OverlayNative
            } else {
                WhiteoutMode::SidecarForTest
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            WhiteoutMode::SidecarForTest
        }
    };
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    let layer = karyon_oci::build_tar_with_entries(&[
        ("workspace/seed.txt", b"seed-v0".as_slice()),
        ("home/agent/.profile", b"# karyon\n".as_slice()),
    ]);
    let layer_digest = karyon_oci::sha256_digest(&layer);
    let mut fake_reg = CountingFakeRegistry::empty();
    fake_reg.insert_image(
        "karyon-test:pinned",
        karyon_oci::FetchedImage {
            manifest_digest: karyon_oci::sha256_digest(b"manifest-hardening"),
            layers_bottom_first: vec![karyon_oci::FetchedLayer {
                digest: layer_digest,
                tar_bytes: layer,
            }],
            image_env: env,
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    Arc::new(
        CasImageStore::new_with_mode(
            root.join("cas"),
            256 * 1024 * 1024,
            vec![],
            Arc::new(fake_reg),
            mode,
        )
        .unwrap(),
    )
}

fn build_substrate(root: &Path, journal: Arc<NodeOperationalJournal>) -> Arc<dyn Substrate> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } == 0 {
            return Arc::new(
                LinuxNamespaceAdapter::new(
                    root.join("substrate"),
                    journal,
                    QuotaBackingMode::DirectoryTracked,
                )
                .unwrap(),
            );
        }
    }
    Arc::new(FakeMemorySubstrate::new(root.join("substrate"), journal).unwrap())
}

fn build_node(
    root: &Path,
    node_id: &str,
    signer: CapsuleTokenSigner,
    image_store: Arc<CasImageStore>,
) -> Arc<KaryonNode> {
    let journal =
        Arc::new(NodeOperationalJournal::open(&root.join("node-journal.sqlite")).unwrap());
    let substrate = build_substrate(root, journal.clone());
    let broker = Arc::new(CapsuleBrokerRegistry::new(signer, root.join("run/broker")).unwrap());
    let hub = Arc::new(CapsuleHubRegistry::new(root.join("run/hub")).unwrap());
    KaryonNode::new(
        NodeId::new(node_id),
        root.join("node-runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        None,
    )
    .unwrap()
}

struct TestTunnelLink {
    epoch: Epoch,
    node_loop: tokio::task::JoinHandle<()>,
    c2n_pump: tokio::task::JoinHandle<()>,
    n2c_pump: tokio::task::JoinHandle<()>,
}

impl TestTunnelLink {
    /// Immediately severs the tunnel between Control and Node (equivalent to TCP/mTLS drop),
    /// closing both directions even if a Node handler task is currently blocked in a slow RPC.
    fn disconnect(self) {
        self.c2n_pump.abort();
        self.n2c_pump.abort();
        self.node_loop.abort();
    }
}

fn attach_in_process(
    control: &Arc<ControlService>,
    node: &Arc<KaryonNode>,
    unresolved: Vec<ForkKey>,
) -> TestTunnelLink {
    let (ctrl_tx_c2n, mut link_rx_c2n) = tokio::sync::mpsc::unbounded_channel();
    let (link_tx_c2n, node_rx_c2n) = tokio::sync::mpsc::unbounded_channel();
    let (node_tx_n2c, mut link_rx_n2c) = tokio::sync::mpsc::unbounded_channel();
    let (link_tx_n2c, ctrl_rx_n2c) = tokio::sync::mpsc::unbounded_channel();

    let c2n_pump = tokio::spawn(async move {
        while let Some(f) = link_rx_c2n.recv().await {
            if link_tx_c2n.send(f).is_err() {
                break;
            }
        }
    });
    let n2c_pump = tokio::spawn(async move {
        while let Some(f) = link_rx_n2c.recv().await {
            if link_tx_n2c.send(f).is_err() {
                break;
            }
        }
    });

    let epoch = control
        .attach_node(
            node.node_id().clone(),
            node.instance_id().to_owned(),
            ctrl_tx_c2n,
            ctrl_rx_n2c,
        )
        .unwrap();
    let node_loop = node.spawn_control_loop(node_tx_n2c, node_rx_c2n, unresolved);
    TestTunnelLink {
        epoch,
        node_loop,
        c2n_pump,
        n2c_pump,
    }
}

fn test_spec(ns: &str) -> CapsuleSpec {
    let mut s = CapsuleSpec::minimal_for_test("karyon-test:pinned");
    s.namespace = Namespace::new(ns);
    s
}

#[tokio::test]
async fn p0_1_reconnect_race_old_disconnect_does_not_clobber_new_node_route() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let store = make_image_store(root);
    let node = build_node(root, "node-race", signer, store);

    // Attach connection #1 (still open!)
    let (tx_c2n_1, mut rx_c2n_1) = tokio::sync::mpsc::unbounded_channel();
    let (tx_n2c_1, rx_n2c_1) = tokio::sync::mpsc::unbounded_channel();
    let ep1 = control
        .attach_node(node.node_id().clone(), "inst-1".into(), tx_c2n_1, rx_n2c_1)
        .unwrap();
    assert_eq!(ep1, Epoch(1));
    // Drain RegisterAck on conn #1
    let _ = rx_c2n_1.recv().await;

    // Before conn #1 closes, Node reconnects on connection #2 (real live loop)
    let link2 = attach_in_process(&control, &node, Vec::new());
    assert_eq!(link2.epoch, Epoch(2));

    // NOW drop old connection #1 -> its inbound task exits and attempts cleanup!
    drop(tx_n2c_1);
    drop(rx_c2n_1);
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Node MUST STILL be connected on conn #2 (epoch 2) and serve acquire/release!
    assert!(control.is_node_connected(node.node_id()));
    assert_eq!(control.connected_node_epoch(node.node_id()), Some(Epoch(2)));
    let acq = control.acquire_capsule(test_spec("race-ns")).await.unwrap();
    assert_eq!(acq.record.epoch, Epoch(2));

    control
        .release_capsule(&acq.record.capsule_id, &Namespace::new("race-ns"))
        .await
        .unwrap();
    link2.disconnect();
}

#[tokio::test]
async fn p0_2_journal_write_failure_and_activation_failure_never_corrupt_or_hang() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new_with_rpc_timeout(engine, signer.clone(), Duration::from_secs(3));
    let store = make_image_store(root);
    let node = build_node(root, "node-p02", signer, store);
    let link = attach_in_process(&control, &node, Vec::new());

    let parent = control.acquire_capsule(test_spec("p02")).await.unwrap();
    let pid = parent.record.capsule_id.clone();
    control
        .run_turn(&pid, "turn-1".into(), Some(("f.txt".into(), b"v1".to_vec())))
        .await
        .unwrap();

    // Case A: Inject NodeOperationalJournal write failure during Fork staging ->
    // Node MUST NOT send ForkPrepared, Control MUST abort cleanly, parent MUST stay usable!
    node.faults().fail_next_fork_journal.store(true, Ordering::SeqCst);
    let fk_j = ForkKey::new(Namespace::new("p02"), "journal-fail-key");
    let err_j = control
        .fork_capsule(
            fk_j.clone(),
            ForkRequestParams {
                parent_id: pid.clone(),
                timeout_ms: 5_000,
                label: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err_j, ControlError::ForkAborted(_)));
    let auth_j = control.engine().query_fork_authoritative(&fk_j).unwrap().unwrap();
    assert_eq!(auth_j.status, ForkDecisionStatus::Aborted);
    // Parent survived and still runs turns!
    let t2 = control
        .run_turn(&pid, "after-journal-fail".into(), None)
        .await
        .unwrap();
    assert_eq!(t2.turn_seq, 2);

    // Case B: Inject post-COMMIT child activation failure ->
    // Caller MUST receive immediate NodeExecutionFailed (NOT hang!), child enters Faulted,
    // Control keeps COMMITTED immutable, and parent remains Ready for subsequent Forks!
    node.faults()
        .fail_next_fork_activation
        .store(true, Ordering::SeqCst);
    let fk_act = ForkKey::new(Namespace::new("p02"), "act-fail-key");
    let err_act = control
        .fork_capsule(
            fk_act.clone(),
            ForkRequestParams {
                parent_id: pid.clone(),
                timeout_ms: 5_000,
                label: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_act, ControlError::NodeExecutionFailed(_)),
        "expected NodeExecutionFailed on activation failure, got {err_act:?}"
    );
    let auth_act = control.engine().query_fork_authoritative(&fk_act).unwrap().unwrap();
    assert_eq!(auth_act.status, ForkDecisionStatus::Committed);
    assert!(!auth_act.ready);
    assert_eq!(
        control
            .engine()
            .get_capsule(&auth_act.child_id)
            .unwrap()
            .unwrap()
            .lifecycle,
        CapsuleLifecycle::Faulted
    );

    // Parent's active_fork_key was released -> a subsequent Fork succeeds cleanly!
    let fk_ok = ForkKey::new(Namespace::new("p02"), "after-act-fail-ok");
    let ok_out = control
        .fork_capsule(
            fk_ok,
            ForkRequestParams {
                parent_id: pid.clone(),
                timeout_ms: 5_000,
                label: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_out.status, ForkDecisionStatus::Committed);
    assert!(ok_out.ready);

    // Cleanup all capsules
    for cid in [pid, auth_act.child_id, ok_out.child_id] {
        let _ = control.release_capsule(&cid, &Namespace::new("p02")).await;
    }
    link.disconnect();
}

#[tokio::test]
async fn p0_3_lost_fork_prepared_recovers_via_journal_receipt_resubmit() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let store = make_image_store(root);
    let node1 = build_node(root, "node-p03", signer.clone(), store.clone());
    let link1 = attach_in_process(&control, &node1, Vec::new());

    let parent = control.acquire_capsule(test_spec("p03")).await.unwrap();
    let pid = parent.record.capsule_id.clone();
    control
        .run_turn(&pid, "seed".into(), Some(("k.txt".into(), b"from-p03".to_vec())))
        .await
        .unwrap();

    // Drop outgoing ForkPrepared after Node journals it locally!
    node1.faults().drop_next_fork_prepared.store(true, Ordering::SeqCst);
    let fk = ForkKey::new(Namespace::new("p03"), "lost-prepared-key");
    let ctrl_bg = control.clone();
    let fk_bg = fk.clone();
    let pid_bg = pid.clone();
    let fork_task = tokio::spawn(async move {
        ctrl_bg
            .fork_capsule(
                fk_bg,
                ForkRequestParams {
                    parent_id: pid_bg,
                    timeout_ms: 5_000,
                    label: None,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    // Control MUST still be in PREPARED (never received ForkPrepared)
    let mid = control.engine().query_fork_authoritative(&fk).unwrap().unwrap();
    assert_eq!(mid.status, ForkDecisionStatus::Prepared);
    assert!(!mid.ready);

    // Simulate Node disconnect + restart & reconnect!
    link1.disconnect();
    node1.stop_for_restart().await;
    // Waiter fails fast upon disconnect instead of hanging!
    let _ = fork_task.await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let node2 = build_node(root, "node-p03", signer, store);
    let unresolved = node2.recover_from_journal().await.unwrap();
    assert!(unresolved.contains(&fk));
    let link2 = attach_in_process(&control, &node2, unresolved);

    // Wait for automatic recovery loop:
    // Node -> QueryForkDecision -> Control returns Prepared -> Node resends journaled ForkPrepared
    // -> Control commits -> Control sends ForkDecision(Committed) -> Node activates & sends ForkReady!
    let mut recovered_ready = false;
    for _ in 0..80 {
        if let Ok(Some(o)) = control.engine().query_fork_authoritative(&fk)
            && o.status == ForkDecisionStatus::Committed
            && o.ready
        {
            recovered_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered_ready,
        "lost ForkPrepared MUST automatically recover to COMMITTED + READY on Node reconnect!"
    );

    let final_out = control.engine().query_fork_authoritative(&fk).unwrap().unwrap();
    assert_eq!(
        control
            .read_file(&final_out.child_id, "k.txt".into())
            .await
            .unwrap(),
        b"from-p03"
    );

    let _ = control.release_capsule(&pid, &Namespace::new("p03")).await;
    let _ = control
        .release_capsule(&final_out.child_id, &Namespace::new("p03"))
        .await;
    link2.disconnect();
}

#[tokio::test]
async fn p0_4_control_restart_replays_undelivered_outbox_intents_on_reconnect() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let db_path = root.join("control.sqlite");
    let signer = CapsuleTokenSigner::generate();
    let store = make_image_store(root);

    let engine1 = Arc::new(StateEngine::open(&db_path, Arc::new(SystemClock)).unwrap());
    let control1 = ControlService::new(engine1, signer.clone());
    let node1 = build_node(root, "node-p04", signer.clone(), store.clone());
    let link1 = attach_in_process(&control1, &node1, Vec::new());

    let parent = control1.acquire_capsule(test_spec("p04")).await.unwrap();
    let pid = parent.record.capsule_id.clone();
    control1
        .run_turn(&pid, "seed".into(), Some(("o.txt".into(), b"outbox-ok".to_vec())))
        .await
        .unwrap();

    // Commit Fork in Control SQLite, then drop ForkDecision -> `ActivateFork` stays undelivered in outbox!
    control1
        .faults()
        .drop_decision_after_commit
        .store(true, Ordering::SeqCst);
    let fk = ForkKey::new(Namespace::new("p04"), "outbox-replay-key");
    let _ = control1
        .fork_capsule(
            fk.clone(),
            ForkRequestParams {
                parent_id: pid.clone(),
                timeout_ms: 5_000,
                label: None,
            },
        )
        .await;
    let pending_before = control1
        .engine()
        .list_pending_outbox(Some(node1.node_id()))
        .unwrap();
    assert!(
        pending_before.iter().any(|i| i.kind == "ActivateFork"),
        "ActivateFork intent must remain pending in outbox_intents until READY"
    );

    // Tear down Control1 & drop old tunnel (Node itself stays alive WITHOUT calling QueryForkDecision!)
    link1.disconnect();
    drop(control1);

    // Start brand-new Control2 from the SAME SQLite file, attach Node with EMPTY unresolved list
    // so ONLY Control's outbox replay can drive ActivateFork to READY!
    let engine2 = Arc::new(StateEngine::open(&db_path, Arc::new(SystemClock)).unwrap());
    let control2 = ControlService::new(engine2, signer);
    let link2 = attach_in_process(&control2, &node1, Vec::new());

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(Some(o)) = control2.engine().query_fork_authoritative(&fk)
            && o.status == ForkDecisionStatus::Committed
            && o.ready
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready,
        "Control restart outbox replay must drive undelivered ActivateFork to READY!"
    );

    let out = control2.engine().query_fork_authoritative(&fk).unwrap().unwrap();
    // The outbox receipt proves activation. Access after reconnect also requires
    // the current lease's confirmation for this disk and workspace generation.
    tokio::time::timeout(Duration::from_secs(5), async {
        while control2.engine().workspace_confirmation_pending(&out.child_id).unwrap() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("child workspace confirmation on the new lease");
    assert_eq!(
        control2.read_file(&out.child_id, "o.txt".into()).await.unwrap(),
        b"outbox-ok"
    );
    // Verify ActivateFork intent was marked delivered once READY arrived!
    let pending_after = control2
        .engine()
        .list_pending_outbox(Some(node1.node_id()))
        .unwrap();
    assert!(
        !pending_after.iter().any(|i| i.kind == "ActivateFork"),
        "ActivateFork intent should be marked delivered after READY"
    );

    let _ = control2.release_capsule(&pid, &Namespace::new("p04")).await;
    let _ = control2
        .release_capsule(&out.child_id, &Namespace::new("p04"))
        .await;
    link2.disconnect();
}

#[tokio::test]
async fn p0_5_authoritative_epoch_fencing_after_node_reconnect() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let store = make_image_store(root);

    // First attach -> Epoch(1), then disconnect & re-attach -> Epoch(2)
    let node1 = build_node(root, "node-ep", signer.clone(), store.clone());
    let link1 = attach_in_process(&control, &node1, Vec::new());
    assert_eq!(link1.epoch, Epoch(1));
    link1.disconnect();
    node1.stop_for_restart().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let node2 = build_node(root, "node-ep", signer, store);
    let link2 = attach_in_process(&control, &node2, Vec::new());
    assert_eq!(link2.epoch, Epoch(2));

    // Acquire & Fork under Epoch(2) -> BOTH parent and child MUST carry Epoch(2), NOT Epoch(1)!
    let parent = control.acquire_capsule(test_spec("ep-ns")).await.unwrap();
    assert_eq!(parent.record.epoch, Epoch(2));
    control
        .run_turn(&parent.record.capsule_id, "t1".into(), None)
        .await
        .unwrap();

    let fk = ForkKey::new(Namespace::new("ep-ns"), "ep2-fork");
    let out = control
        .fork_capsule(
            fk,
            ForkRequestParams {
                parent_id: parent.record.capsule_id.clone(),
                timeout_ms: 5_000,
                label: None,
            },
        )
        .await
        .unwrap();
    let child_rec = control
        .engine()
        .get_capsule(&out.child_id)
        .unwrap()
        .unwrap();
    assert_eq!(child_rec.epoch, Epoch(2));

    // Stale Epoch(1) token MUST be rejected with 403 on child Broker UDS, while Epoch(2) passes!
    let stale_tok = control
        .mint_capsule_token(
            &out.child_id,
            &Namespace::new("ep-ns"),
            &out.budget_pool_id,
            Epoch(1),
        )
        .unwrap();
    let fresh_tok = control
        .mint_capsule_token(
            &out.child_id,
            &Namespace::new("ep-ns"),
            &out.budget_pool_id,
            Epoch(2),
        )
        .unwrap();
    let stale_probe = control
        .probe_governance(&out.child_id, stale_tok, None)
        .await
        .unwrap();
    assert_eq!(stale_probe.broker_status, 403);
    let fresh_probe = control
        .probe_governance(&out.child_id, fresh_tok, None)
        .await
        .unwrap();
    assert_eq!(fresh_probe.broker_status, 200);

    let _ = control
        .release_capsule(&parent.record.capsule_id, &Namespace::new("ep-ns"))
        .await;
    let _ = control
        .release_capsule(&out.child_id, &Namespace::new("ep-ns"))
        .await;
    link2.disconnect();
}

#[tokio::test]
async fn p1_7_rpc_timeout_cancel_cleanup_and_disconnect_fail_fast() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    // Tight 120ms RPC timeout for fast deterministic timeout testing
    let control =
        ControlService::new_with_rpc_timeout(engine.clone(), signer.clone(), Duration::from_millis(120));
    let store = make_image_store(root);
    let node = build_node(root, "node-p17", signer.clone(), store.clone());
    let link = attach_in_process(&control, &node, Vec::new());

    let acq = control.acquire_capsule(test_spec("p17")).await.unwrap();
    let cid = acq.record.capsule_id.clone();

    // 1. Slow turn exceeds 120ms RPC timeout -> returns RpcTimeout and cleans up pending map!
    node.faults().delay_next_turn_ms.store(350, Ordering::SeqCst);
    let res = control.run_turn(&cid, "slow-turn".into(), None).await;
    assert!(matches!(res, Err(ControlError::RpcTimeout(_))));
    assert_eq!(control.pending_rpc_count(), 0);
    tokio::time::sleep(Duration::from_millis(380)).await;

    // 2. Caller cancels/drops future mid-flight -> RAII guard cleans up pending map immediately!
    node.faults().delay_next_turn_ms.store(300, Ordering::SeqCst);
    let ctrl_c = control.clone();
    let cid_c = cid.clone();
    let cancelled = tokio::spawn(async move { ctrl_c.run_turn(&cid_c, "cancel-me".into(), None).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    cancelled.abort();
    let _ = cancelled.await;
    assert_eq!(control.pending_rpc_count(), 0);
    tokio::time::sleep(Duration::from_millis(320)).await;

    // 3. Disconnect fail-fast with a LONG 10s RPC timeout -> proves disconnect itself immediately
    //    fails waiters with NodeUnavailable in <500ms rather than waiting for timeout!
    link.disconnect();
    let control_long =
        ControlService::new_with_rpc_timeout(engine, signer, Duration::from_secs(10));
    let link_long = attach_in_process(&control_long, &node, Vec::new());

    node.faults().delay_next_turn_ms.store(5_000, Ordering::SeqCst);
    let ctrl_d = control_long.clone();
    let cid_d = cid.clone();
    let t0 = std::time::Instant::now();
    let inflight = tokio::spawn(async move { ctrl_d.run_turn(&cid_d, "drop-me".into(), None).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    link_long.disconnect();
    let drop_res = inflight.await.unwrap();
    assert!(
        matches!(drop_res, Err(ControlError::NodeUnavailable(_))),
        "expected immediate NodeUnavailable on disconnect, got {drop_res:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "disconnect must fail fast rather than waiting for 10s RPC timeout (elapsed={:?})",
        t0.elapsed()
    );
    assert_eq!(control_long.pending_rpc_count(), 0);
    // Reattach briefly to cleanly release the test capsule and unmount its OverlayFS
    let link_cleanup = attach_in_process(&control_long, &node, Vec::new());
    let _ = control_long
        .release_capsule(&cid, &Namespace::new("p17"))
        .await;
    link_cleanup.disconnect();
    node.stop_for_restart().await;
    let _ = store;
}

#[tokio::test]
async fn acknowledged_turn_without_reconnection_reports_unknown_outcome() {
    use karyon_control::ControlCommand;
    use karyon_schema::{BudgetPoolId, ControlToNodeFrame, NodeToControlFrame};
    use tokio::sync::mpsc::unbounded_channel;

    let dir = test_tempdir();
    let db = Arc::new(
        StateEngine::open(&dir.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
    );
    let control = ControlService::new_with_rpc_timeout(
        db.clone(),
        CapsuleTokenSigner::generate(),
        Duration::from_millis(250),
    );
    let node = NodeId::new("lost-turn");
    let cid = CapsuleId::new("branch");
    let (send, mut requests) = unbounded_channel();
    let (replies, recv) = unbounded_channel();
    control
        .attach_node(node.clone(), "disk_v1_original".into(), send, recv)
        .unwrap();
    db.apply(ControlCommand::RegisterCapsule {
        capsule_id: cid.clone(),
        namespace: Namespace::new("default"),
        node_id: node,
        budget_pool_id: BudgetPoolId::new("family"),
        family_baseline_id: "base".into(),
        initial_generation_id: "volume".into(),
        epoch: Epoch(1),
    })
    .unwrap();

    // The Node acknowledges delegation to a detached shim and disappears.
    // No reconnect occurs before the caller's deadline.
    let fault = async move {
        while let Some(frame) = requests.recv().await {
            if let ControlToNodeFrame::RunTurn {
                request_id,
                capsule_id,
                recover_result,
                ..
            } = frame
            {
                assert!(recover_result);
                replies
                    .send(NodeToControlFrame::TurnRecoverable {
                        request_id,
                        capsule_id,
                        epoch: Epoch(1),
                    })
                    .unwrap();
                return;
            }
        }
        panic!("turn was never dispatched");
    };
    let (result, injected) = tokio::join!(
        control.run_turn(&cid, "only once".into(), None),
        tokio::time::timeout(Duration::from_secs(3), fault),
    );
    injected.expect("turn delegation");
    assert!(matches!(result, Err(ControlError::TurnOutcomeUnknown)));
    assert_eq!(control.pending_rpc_count(), 0);
}

#[tokio::test]
async fn p1_8_control_to_node_grant_sync_revoke_and_reconnect_resync() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let store = make_image_store(root);
    let node1 = build_node(root, "node-p18", signer.clone(), store.clone());
    let link1 = attach_in_process(&control, &node1, Vec::new());

    let router = build_http_router_with_auth(control.clone(), HttpAuthConfig::open_local_dev());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = reqwest::Client::new();

    let acq: AcquireApiResponse = client
        .post(format!("{base}/v1/capsules"))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&test_spec("grant-ns"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = acq.record.capsule_id.clone();

    // Mismatched path capsule ID MUST return 400 Bad Request!
    let mut bad_grant = CapabilityGrant {
        grant_id: "g-bad".into(),
        capsule_id: CapsuleId::new("cap_other"),
        namespace: Namespace::new("grant-ns"),
        capability_id: "git-push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/repo".into(),
            ref_patterns: vec!["refs/heads/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: acq.record.epoch,
        created_at_ms: 1_000,
        expires_at_ms: None,
        revoked: false,
    };
    let bad_resp = client
        .post(format!("{base}/v1/capsules/{}/grants", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&bad_grant)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Valid grant via HTTP API -> automatically synced over tunnel to Node Hub UDS!
    bad_grant.grant_id = "g-live-1".into();
    bad_grant.capsule_id = cid.clone();
    let ok_resp = client
        .post(format!("{base}/v1/capsules/{}/grants", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&bad_grant)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::CREATED);

    let probe1: GovernanceProbeApiResponse = client
        .post(format!("{base}/v1/capsules/{}/governance-check", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&serde_json::json!({
            "presentedToken": acq.capsule_token,
            "requiredGrantCapability": "git-push"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(probe1.hub_grant_allowed);

    // Revoke via HTTP API -> immediately revoked on Node Hub UDS!
    let rev_resp = client
        .post(format!("{base}/v1/capsules/{}/grants/g-live-1/revoke", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), reqwest::StatusCode::NO_CONTENT);

    let probe2: GovernanceProbeApiResponse = client
        .post(format!("{base}/v1/capsules/{}/governance-check", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&serde_json::json!({
            "presentedToken": acq.capsule_token,
            "requiredGrantCapability": "git-push"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!probe2.hub_grant_allowed);

    // Issue a fresh grant, then restart Node -> Control MUST automatically re-sync it on reconnect!
    bad_grant.grant_id = "g-live-2".into();
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules/{}/grants", cid.0))
            .header("X-Karyon-Namespace", "grant-ns")
            .json(&bad_grant)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CREATED
    );
    link1.disconnect();
    node1.stop_for_restart().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let node2 = build_node(root, "node-p18", signer, store);
    let unresolved = node2.recover_from_journal().await.unwrap();
    let link2 = attach_in_process(&control, &node2, unresolved);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let probe3: GovernanceProbeApiResponse = client
        .post(format!("{base}/v1/capsules/{}/governance-check", cid.0))
        .header("X-Karyon-Namespace", "grant-ns")
        .json(&serde_json::json!({
            "presentedToken": acq.capsule_token,
            "requiredGrantCapability": "git-push"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        probe3.hub_grant_allowed,
        "active grant must be automatically re-synced to Node Hub after Node restart!"
    );

    let _ = control.release_capsule(&cid, &Namespace::new("grant-ns")).await;
    link2.disconnect();
}

#[tokio::test]
async fn p1_9_http_api_auth_namespace_isolation_and_idempotent_acquire() {
    let tmp = test_tempdir();
    let root = tmp.path();
    let engine =
        Arc::new(StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap());
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer.clone());
    let store = make_image_store(root);
    let node = build_node(root, "node-p19", signer, store);
    let link = attach_in_process(&control, &node, Vec::new());

    let mut keys = HashMap::new();
    keys.insert("key-team-a".to_owned(), Namespace::new("team-a"));
    keys.insert("key-team-b".to_owned(), Namespace::new("team-b"));
    let router = build_http_router_with_auth(control.clone(), HttpAuthConfig::with_namespace_keys(keys));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = reqwest::Client::new();

    // 1. /v1/health stays open; missing/bad bearer token on /v1/capsules -> 401 Unauthorized!
    assert_eq!(
        client.get(format!("{base}/v1/health")).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules"))
            .json(&test_spec("team-a"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules"))
            .bearer_auth("wrong-key")
            .json(&test_spec("team-a"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 2. Spoofing X-Karyon-Namespace with team-a key -> 403 Forbidden!
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules"))
            .bearer_auth("key-team-a")
            .header("X-Karyon-Namespace", "team-b")
            .json(&test_spec("team-b"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 3. Idempotent Acquire with Idempotency-Key: same spec returns exact same capsule_id,
    //    different spec returns 409 Conflict!
    let acq1: AcquireApiResponse = client
        .post(format!("{base}/v1/capsules"))
        .bearer_auth("key-team-a")
        .header("Idempotency-Key", "acq-idem-1")
        .json(&test_spec("team-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let acq2: AcquireApiResponse = client
        .post(format!("{base}/v1/capsules"))
        .bearer_auth("key-team-a")
        .header("Idempotency-Key", "acq-idem-1")
        .json(&test_spec("team-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acq1.record.capsule_id, acq2.record.capsule_id);

    let mut diff_spec = test_spec("team-a");
    diff_spec.resources.memory_mb = 4096;
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules"))
            .bearer_auth("key-team-a")
            .header("Idempotency-Key", "acq-idem-1")
            .json(&diff_spec)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );

    // 4. Cross-namespace access by team-b to team-a's capsule MUST return 403 Forbidden across all routes!
    let cid = &acq1.record.capsule_id.0;
    assert_eq!(
        client
            .get(format!("{base}/v1/capsules/{cid}"))
            .bearer_auth("key-team-b")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules/{cid}/turns"))
            .bearer_auth("key-team-b")
            .json(&serde_json::json!({ "prompt": "steal" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/capsules/{cid}/files?path=seed.txt"))
            .bearer_auth("key-team-b")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules/{cid}/release"))
            .bearer_auth("key-team-b")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // Authorized team-a access succeeds!
    assert_eq!(
        client
            .get(format!("{base}/v1/capsules/{cid}"))
            .bearer_auth("key-team-a")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/capsules/{cid}/release"))
            .bearer_auth("key-team-a")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    link.disconnect();
}
