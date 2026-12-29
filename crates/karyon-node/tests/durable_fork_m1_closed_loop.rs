use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{
    AcquireApiResponse, ControlService, GovernanceProbeApiResponse, MtlsClusterBundle,
    ReleaseApiResponse, StateEngine, TurnApiResponse, build_http_router, serve_mtls_yamux_acceptor,
};
use karyon_drivers::QuiesceFaultMode;
use karyon_hub::CapsuleHubRegistry;
use karyon_node::{KaryonNode, connect_outbound_mtls_yamux};
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
use karyon_schema::{
    CapabilityGrant, CapsuleId, CapsuleLifecycle, CapsuleSpec, Epoch, ForkDecisionStatus, ForkKey,
    ForkOutcome, ForkRequestParams, GitGrantScope, GrantScope, Namespace, NodeId, SystemClock,
};
use karyon_substrate::{
    FakeMemorySubstrate, GcState, NodeOperationalJournal, Substrate,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use karyon_substrate::{LinuxEnvironmentManifest, LinuxNamespaceAdapter, QuotaBackingMode};

fn make_pinned_image_store(root: &Path) -> (Arc<CasImageStore>, String) {
    let archive_path = root.join("pinned-m1-archive.tar");
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    let digest = karyon_oci::write_sample_docker_archive(
        &archive_path,
        &[
            vec![
                ("etc/os-release", b"NAME=KaryonM1\n".as_slice()),
                ("workspace/seed.txt", b"seed-from-oci-v0".as_slice()),
            ],
            vec![("home/agent/.profile", b"# karyon\n".as_slice())],
        ],
        &env,
        Some("/workspace"),
    )
    .unwrap();

    // Also pre-populate CountingFakeRegistry with the exact same pinned image ref so
    // `prepare_image("karyon-m1:pinned")` resolves offline deterministically.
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

    let mut fake_reg = CountingFakeRegistry::empty();
    let layer0 = karyon_oci::build_tar_with_entries(&[
        ("etc/os-release", b"NAME=KaryonM1\n".as_slice()),
        ("workspace/seed.txt", b"seed-from-oci-v0".as_slice()),
        ("home/agent/.profile", b"# karyon\n".as_slice()),
    ]);
    let layer0_digest = karyon_oci::sha256_digest(&layer0);
    fake_reg.insert_image(
        "karyon-m1:pinned",
        karyon_oci::FetchedImage {
            manifest_digest: digest.clone(),
            layers_bottom_first: vec![karyon_oci::FetchedLayer {
                digest: layer0_digest,
                tar_bytes: layer0,
            }],
            image_env: env,
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    let store = Arc::new(
        CasImageStore::new_with_mode(
            root.join("cas"),
            256 * 1024 * 1024,
            vec![],
            Arc::new(fake_reg),
            mode,
        )
        .unwrap(),
    );
    (store, digest)
}

fn build_substrate(
    root: &Path,
    journal: Arc<NodeOperationalJournal>,
) -> (Arc<dyn Substrate>, &'static str) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } == 0 {
            let adapter = LinuxNamespaceAdapter::new(
                root.join("substrate"),
                journal,
                QuotaBackingMode::DirectoryTracked,
            )
            .unwrap();
            return (Arc::new(adapter), "linux-overlayfs-index-off");
        }
    }
    (
        Arc::new(FakeMemorySubstrate::new(root.join("substrate"), journal).unwrap()),
        "fake-memory",
    )
}

fn test_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    {
        // Always place Linux/WSL2 state on native ext4 (/var/tmp), never /mnt/c!
        tempfile::tempdir_in("/var/tmp").unwrap()
    }
    #[cfg(not(target_os = "linux"))]
    {
        tempfile::tempdir().unwrap()
    }
}

struct TestCluster {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    http_base: String,
    http_client: reqwest::Client,
    control: Arc<ControlService>,
    signer: CapsuleTokenSigner,
    image_store: Arc<CasImageStore>,
    node: Arc<KaryonNode>,
    node_loop: tokio::task::JoinHandle<()>,
    mtls: Option<(SocketAddr, MtlsClusterBundle, tokio::task::JoinHandle<()>)>,
    substrate_label: &'static str,
    pinned_image_digest: String,
}

impl TestCluster {
    async fn start_single_host_4b() -> Self {
        let tmp = test_tempdir();
        let root = tmp.path().to_path_buf();
        let engine = Arc::new(
            StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
        );
        let signer = CapsuleTokenSigner::generate();
        let control = ControlService::new(engine, signer.clone());
        let (image_store, pinned_image_digest) = make_pinned_image_store(&root);

        let (node, substrate_label) =
            Self::build_node(&root, signer.clone(), image_store.clone()).await;
        let (tx_c2n, rx_c2n) = tokio::sync::mpsc::unbounded_channel();
        let (tx_n2c, rx_n2c) = tokio::sync::mpsc::unbounded_channel();
        control
            .attach_node(
                node.node_id().clone(),
                node.instance_id().to_owned(),
                tx_c2n,
                rx_n2c,
            )
            .unwrap();
        let node_loop = node.spawn_control_loop(tx_n2c, rx_c2n, Vec::new());

        let router = build_http_router(control.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        assert!(
            control
                .wait_for_node(node.node_id(), Duration::from_secs(2))
                .await
        );

        Self {
            _tmp: tmp,
            root,
            http_base: format!("http://{addr}"),
            http_client: reqwest::Client::new(),
            control,
            signer,
            image_store,
            node,
            node_loop,
            mtls: None,
            substrate_label,
            pinned_image_digest,
        }
    }

    async fn start_separated_mtls_yamux_4c() -> Self {
        let tmp = test_tempdir();
        let root = tmp.path().to_path_buf();
        let engine = Arc::new(
            StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
        );
        let signer = CapsuleTokenSigner::generate();
        let control = ControlService::new(engine, signer.clone());
        let (image_store, pinned_image_digest) = make_pinned_image_store(&root);

        let bundle = MtlsClusterBundle::generate_for_local_cluster().unwrap();
        let tls_srv = bundle.build_server_config().unwrap();
        let tun_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tun_addr = tun_listener.local_addr().unwrap();
        let ctrl_for_tun = control.clone();
        tokio::spawn(async move {
            serve_mtls_yamux_acceptor(tun_listener, tls_srv, move |nid, inst, tx, rx| {
                let _ = ctrl_for_tun.attach_node(nid, inst, tx, rx);
            })
            .await;
        });

        let (node, substrate_label) =
            Self::build_node(&root, signer.clone(), image_store.clone()).await;
        let tls_cli = bundle.build_client_config().unwrap();
        let tun = connect_outbound_mtls_yamux(
            tun_addr,
            "localhost",
            tls_cli,
            node.node_id().clone(),
            node.instance_id().to_owned(),
        )
        .await
        .unwrap();
        let node_loop = node.spawn_control_loop(tun.tx_to_control, tun.rx_from_control, Vec::new());

        let router = build_http_router(control.clone());
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(http_listener, router).await;
        });

        assert!(
            control
                .wait_for_node(node.node_id(), Duration::from_secs(3))
                .await
        );

        Self {
            _tmp: tmp,
            root,
            http_base: format!("http://{http_addr}"),
            http_client: reqwest::Client::new(),
            control,
            signer,
            image_store,
            node,
            node_loop,
            mtls: Some((tun_addr, bundle, tun.driver_task)),
            substrate_label,
            pinned_image_digest,
        }
    }

    async fn build_node(
        root: &Path,
        signer: CapsuleTokenSigner,
        image_store: Arc<CasImageStore>,
    ) -> (Arc<KaryonNode>, &'static str) {
        let journal =
            Arc::new(NodeOperationalJournal::open(&root.join("node-journal.sqlite")).unwrap());
        let (substrate, label) = build_substrate(root, journal.clone());
        let broker =
            Arc::new(CapsuleBrokerRegistry::new(signer, root.join("run/broker")).unwrap());
        let hub = Arc::new(CapsuleHubRegistry::new(root.join("run/hub")).unwrap());
        let node = KaryonNode::new(
            NodeId::new("node-1"),
            root.join("node-runtime"),
            substrate,
            image_store,
            journal,
            broker,
            hub,
            None,
        )
        .unwrap();
        (node, label)
    }

    /// Simulates a full Node daemon restart: tears down in-memory Node & tunnel, reopens
    /// `node-journal.sqlite` from disk, recovers committed branches & mounts, and reconnects to
    /// the original Control Plane (in-process in 4B, or fresh mTLS/Yamux dial in 4C).
    async fn restart_node_and_reconnect(&mut self) {
        let previous_epoch = self.control.engine().node_recovery(self.node.node_id()).unwrap().epoch;
        self.node_loop.abort();
        if let Some((_, _, drv)) = self.mtls.as_ref() {
            drv.abort();
        }
        self.node.stop_for_restart().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let (new_node, _) =
            Self::build_node(&self.root, self.signer.clone(), self.image_store.clone()).await;
        let unresolved = new_node.recover_from_journal().await.unwrap();

        if let Some((tun_addr, bundle, _)) = &self.mtls {
            let tls_cli = bundle.build_client_config().unwrap();
            let tun = connect_outbound_mtls_yamux(
                *tun_addr,
                "localhost",
                tls_cli,
                new_node.node_id().clone(),
                new_node.instance_id().to_owned(),
            )
            .await
            .unwrap();
            self.node_loop =
                new_node.spawn_control_loop(tun.tx_to_control, tun.rx_from_control, unresolved);
            self.mtls = Some((*tun_addr, bundle.clone(), tun.driver_task));
        } else {
            let (tx_c2n, rx_c2n) = tokio::sync::mpsc::unbounded_channel();
            let (tx_n2c, rx_n2c) = tokio::sync::mpsc::unbounded_channel();
            self.control
                .attach_node(
                    new_node.node_id().clone(),
                    new_node.instance_id().to_owned(),
                    tx_c2n,
                    rx_n2c,
                )
                .unwrap();
            self.node_loop = new_node.spawn_control_loop(tx_n2c, rx_c2n, unresolved);
        }
        self.node = new_node;
        assert!(
            self.control
                .wait_for_node(self.node.node_id(), Duration::from_secs(3))
                .await
        );
        let ready: Vec<_> = self.node.journal().load_capsules().unwrap().into_iter()
            .filter(|r|r.lifecycle == karyon_schema::CapsuleLifecycle::Ready).collect();
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.control.connected_node_epoch(self.node.node_id()).is_none_or(|e| e <= previous_epoch) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            while ready.iter().any(|r| self.control.engine().workspace_confirmation_pending(&r.capsule_id).unwrap()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("reconnected Node must finish retained branch recovery");
    }

    async fn http_acquire(&self, namespace: &str) -> AcquireApiResponse {
        let mut spec = CapsuleSpec::minimal_for_test("karyon-m1:pinned");
        spec.namespace = Namespace::new(namespace);
        let resp = self
            .http_client
            .post(format!("{}/v1/capsules", self.http_base))
            .header("X-Karyon-Namespace", namespace)
            .json(&spec)
            .send()
            .await
            .unwrap();
        let status=resp.status();
        let bytes=resp.bytes().await.unwrap();
        assert_eq!(status, reqwest::StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn http_fork_raw(
        &self,
        namespace: &str,
        request_id: &str,
        parent_id: &CapsuleId,
        timeout_ms: u64,
    ) -> reqwest::Response {
        self.http_client
            .post(format!("{}/v1/capsules/{}/fork", self.http_base, parent_id.0))
            .header("Idempotency-Key", request_id)
            .header("X-Karyon-Namespace", namespace)
            .json(&ForkRequestParams {
                parent_id: parent_id.clone(),
                timeout_ms,
                label: None,
            })
            .send()
            .await
            .unwrap()
    }

    async fn http_turn(
        &self,
        namespace: &str,
        capsule_id: &CapsuleId,
        prompt: &str,
        file: Option<(&str, &str)>,
    ) -> TurnApiResponse {
        let body = serde_json::json!({
            "prompt": prompt,
            "writeFilePath": file.map(|(p, _)| p),
            "writeFileContent": file.map(|(_, c)| c),
        });
        let resp = self
            .http_client
            .post(format!("{}/v1/capsules/{}/turns", self.http_base, capsule_id.0))
            .header("X-Karyon-Namespace", namespace)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        resp.json().await.unwrap()
    }

    async fn http_read_file(
        &self,
        namespace: &str,
        capsule_id: &CapsuleId,
        rel_path: &str,
    ) -> Vec<u8> {
        let resp = self
            .http_client
            .get(format!(
                "{}/v1/capsules/{}/files?path={}",
                self.http_base, capsule_id.0, rel_path
            ))
            .header("X-Karyon-Namespace", namespace)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        resp.bytes().await.unwrap().to_vec()
    }

    async fn http_release(&self, namespace: &str, capsule_id: &CapsuleId) -> ReleaseApiResponse {
        let resp = self
            .http_client
            .post(format!(
                "{}/v1/capsules/{}/release",
                self.http_base, capsule_id.0
            ))
            .header("X-Karyon-Namespace", namespace)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        resp.json().await.unwrap()
    }

    async fn http_issue_grant(&self, namespace: &str, grant: &CapabilityGrant) {
        let resp = self
            .http_client
            .post(format!(
                "{}/v1/capsules/{}/grants",
                self.http_base, grant.capsule_id.0
            ))
            .header("X-Karyon-Namespace", namespace)
            .json(grant)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    }

    async fn http_probe_gov(
        &self,
        namespace: &str,
        capsule_id: &CapsuleId,
        token: &str,
        grant_cap: Option<&str>,
    ) -> GovernanceProbeApiResponse {
        let resp = self
            .http_client
            .post(format!(
                "{}/v1/capsules/{}/governance-check",
                self.http_base, capsule_id.0
            ))
            .header("X-Karyon-Namespace", namespace)
            .json(&serde_json::json!({
                "presentedToken": token,
                "requiredGrantCapability": grant_cap,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        resp.json().await.unwrap()
    }
}

/// Runs the ENTIRE First Development Ticket (`.scratch/durable-fork/issues/01-durable-fork.md`)
/// against a cluster (works identically for both Mode 4B single-host AND Mode 4C mTLS/Yamux!).
async fn run_first_development_ticket(cluster: &mut TestCluster, mode_tag: &str) {
    eprintln!(
        "[{mode_tag}] Running First Development Ticket on substrate={} oci_digest={}",
        cluster.substrate_label, cluster.pinned_image_digest
    );

    // 1. Acquire parent in team-a, grant restricted `git-push`, persist turn k=1 + file
    let parent_acq = cluster.http_acquire("team-a").await;
    let parent_id = parent_acq.record.capsule_id.clone();
    let parent_pool = parent_acq.record.budget_pool_id.clone();
    let parent_token = parent_acq.capsule_token.clone();

    let restricted_grant = CapabilityGrant {
        grant_id: "grant-git-push-parent".into(),
        capsule_id: parent_id.clone(),
        namespace: Namespace::new("team-a"),
        capability_id: "git-push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/svc".into(),
            ref_patterns: vec!["refs/heads/fix/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: Epoch(1),
        created_at_ms: 1_000,
        expires_at_ms: None,
        revoked: false,
    };
    // Issue restricted grant strictly via Control HTTP API -> synced over tunnel to Node Hub UDS!
    cluster.http_issue_grant("team-a", &restricted_grant).await;

    let p_t1 = cluster
        .http_turn(
            "team-a",
            &parent_id,
            "parent-turn-1",
            Some(("state.txt", "pre-fork-v1")),
        )
        .await;
    assert_eq!(p_t1.turn_seq, 1);

    // Verify parent Broker & Hub governance on real per-Capsule UDS origins
    let p_gov = cluster
        .http_probe_gov("team-a", &parent_id, &parent_token, Some("git-push"))
        .await;
    assert_eq!(p_gov.broker_status, 200);
    assert!(p_gov.hub_grant_allowed);
    assert_eq!(p_gov.budget_pool_id.as_ref(), Some(&parent_pool));

    // 2 & 3. Fork with fixed key + simulate lost first successful ACK, then client retry!
    cluster
        .control
        .faults()
        .drop_first_client_ack
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let lost_resp = cluster
        .http_fork_raw("team-a", "ticket-key-1", &parent_id, 5_000)
        .await;
    assert_eq!(lost_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    // Client retries exact same request -> returns exact committed child without duplicating!
    let retry_resp = cluster
        .http_fork_raw("team-a", "ticket-key-1", &parent_id, 5_000)
        .await;
    assert_eq!(retry_resp.status(), reqwest::StatusCode::OK);
    let fork_out: ForkOutcome = retry_resp.json().await.unwrap();
    assert_eq!(fork_out.status, ForkDecisionStatus::Committed);
    assert!(fork_out.ready);
    assert_eq!(fork_out.budget_pool_id, parent_pool);
    let child_id = fork_out.child_id.clone();
    assert_ne!(child_id, parent_id);

    // Verify per-Capsule governance invariants on child:
    // - Child's own token succeeds on child Broker UDS and shares parent's Budget Pool
    // - Copied parent token REJECTED on child Broker UDS with 403 Forbidden!
    // - Parent's restricted `git-push` grant NOT inherited by child on Hub UDS!
    let child_rec = cluster.control.engine().get_capsule(&child_id).unwrap().unwrap();
    let child_token = cluster
        .control
        .mint_capsule_token(&child_id, &Namespace::new("team-a"), &parent_pool, child_rec.epoch)
        .unwrap();
    let child_own_gov = cluster
        .http_probe_gov("team-a", &child_id, &child_token, Some("git-push"))
        .await;
    assert_eq!(child_own_gov.broker_status, 200);
    assert_eq!(child_own_gov.budget_pool_id.as_ref(), Some(&parent_pool));
    assert!(
        !child_own_gov.hub_grant_allowed,
        "child must NOT inherit parent's restricted Capability Grant!"
    );

    let child_replayed_parent_tok = cluster
        .http_probe_gov("team-a", &child_id, &parent_token, None)
        .await;
    assert_eq!(
        child_replayed_parent_tok.broker_status, 403,
        "copied parent token MUST be rejected with 403 on child Broker UDS!"
    );

    // 3b. Advance parent and child independently
    let p_t2 = cluster
        .http_turn(
            "team-a",
            &parent_id,
            "parent-turn-2",
            Some(("state.txt", "parent-after-fork")),
        )
        .await;
    let c_t2 = cluster
        .http_turn(
            "team-a",
            &child_id,
            "child-turn-2",
            Some(("state.txt", "child-after-fork")),
        )
        .await;
    assert_eq!(p_t2.turn_seq, 2);
    assert_eq!(c_t2.turn_seq, 2);
    assert_ne!(p_t2.session_id, c_t2.session_id);

    let sealed_gen = cluster
        .node
        .capsule_branch(&child_id)
        .await
        .unwrap()
        .ancestor_generation_ids
        .last()
        .cloned()
        .unwrap();

    // 3c. Release parent FIRST, then restart Node!
    let rel_parent = cluster.http_release("team-a", &parent_id).await;
    assert_eq!(rel_parent.capsule_id, parent_id);
    cluster.restart_node_and_reconnect().await;

    // 4. Retry original Fork key against original Control AFTER parent release + Node restart!
    let post_restart_retry = cluster
        .http_fork_raw("team-a", "ticket-key-1", &parent_id, 5_000)
        .await;
    assert_eq!(post_restart_retry.status(), reqwest::StatusCode::OK);
    let retried_out: ForkOutcome = post_restart_retry.json().await.unwrap();
    assert_eq!(retried_out.child_id, child_id);
    assert_eq!(retried_out.parent_lifecycle, CapsuleLifecycle::Released);
    assert_eq!(retried_out.child_lifecycle, Some(CapsuleLifecycle::Ready));

    // Child reads BOTH pre-fork OCI seed AND its own post-fork write (NOT parent's write!)
    assert_eq!(
        cluster.http_read_file("team-a", &child_id, "seed.txt").await,
        b"seed-from-oci-v0"
    );
    assert_eq!(
        cluster.http_read_file("team-a", &child_id, "state.txt").await,
        b"child-after-fork"
    );
    // Child continues its own turn 3 seamlessly from recovered session state!
    let c_t3 = cluster
        .http_turn(
            "team-a",
            &child_id,
            "child-turn-3",
            Some(("after_restart.txt", "alive")),
        )
        .await;
    assert_eq!(c_t3.turn_seq, 3);
    assert_eq!(
        cluster
            .http_read_file("team-a", &child_id, "after_restart.txt")
            .await,
        b"alive"
    );
    // Verify no duplicate fork records were created by retries
    assert_eq!(cluster.control.engine().count_fork_operations().unwrap(), 1);

    // 5a. Same key with DIFFERENT parameters -> 409 Conflict!
    let conflict_resp = cluster
        .http_fork_raw("team-a", "ticket-key-1", &parent_id, 9_999)
        .await;
    assert_eq!(conflict_resp.status(), reqwest::StatusCode::CONFLICT);

    // 5b. Another Namespace using the EXACT same text request key "ticket-key-1" -> independent child!
    let ns_b_parent = cluster.http_acquire("team-b").await;
    let ns_b_fork = cluster
        .http_fork_raw(
            "team-b",
            "ticket-key-1",
            &ns_b_parent.record.capsule_id,
            5_000,
        )
        .await;
    assert_eq!(ns_b_fork.status(), reqwest::StatusCode::OK);
    let ns_b_out: ForkOutcome = ns_b_fork.json().await.unwrap();
    assert_ne!(ns_b_out.child_id, child_id);
    assert_eq!(ns_b_out.fork_key.namespace.0, "team-b");

    // 5c. Concurrent distinct keys on same quiescent parent -> FIFO serialization + wait measured!
    let fifo_parent = ns_b_parent.record.capsule_id.clone();
    cluster
        .node
        .faults()
        .hold_next_fork_stage
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let http_base_a = cluster.http_base.clone();
    let client_a = cluster.http_client.clone();
    let pid_a = fifo_parent.clone();
    let task_a = tokio::spawn(async move {
        client_a
            .post(format!("{http_base_a}/v1/capsules/{}/fork", pid_a.0))
            .header("Idempotency-Key", "fifo-key-a")
            .header("X-Karyon-Namespace", "team-b")
            .json(&ForkRequestParams {
                parent_id: pid_a,
                timeout_ms: 5_000,
                label: None,
            })
            .send()
            .await
            .unwrap()
            .json::<ForkOutcome>()
            .await
            .unwrap()
    });

    // Wait until Fork A is parked inside staging, then enqueue Fork B and hold 45ms!
    cluster.node.faults().stage_hold_reached.notified().await;
    let http_base_b = cluster.http_base.clone();
    let client_b = cluster.http_client.clone();
    let pid_b = fifo_parent.clone();
    let task_b = tokio::spawn(async move {
        client_b
            .post(format!("{http_base_b}/v1/capsules/{}/fork", pid_b.0))
            .header("Idempotency-Key", "fifo-key-b")
            .header("X-Karyon-Namespace", "team-b")
            .json(&ForkRequestParams {
                parent_id: pid_b,
                timeout_ms: 5_000,
                label: None,
            })
            .send()
            .await
            .unwrap()
            .json::<ForkOutcome>()
            .await
            .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(45)).await;
    cluster.node.faults().stage_hold_release.notify_waiters();

    let (out_a, out_b) = tokio::join!(task_a, task_b);
    let out_a = out_a.unwrap();
    let out_b = out_b.unwrap();
    assert_ne!(out_a.child_id, out_b.child_id);
    assert!(out_a.decision_seq < out_b.decision_seq);
    let b_timings = out_b.node_timings_us.unwrap();
    eprintln!(
        "[{mode_tag} FIFO QUEUE] ForkB queue_wait_us={} total_node_us={}",
        b_timings.queue_wait_us, b_timings.total_node_us
    );
    assert!(
        b_timings.queue_wait_us >= 30_000,
        "Fork B's Node-measured queue_wait_us ({}) must include >=30ms waiting behind Fork A!",
        b_timings.queue_wait_us
    );

    // 6. Failure checks: Driver quiesce timeout -> aborts cleanly, parent recovers & stays usable!
    cluster
        .node
        .set_capsule_quiesce_fault(&fifo_parent, QuiesceFaultMode::HangMs(250))
        .await;
    let timeout_resp = cluster
        .http_fork_raw("team-b", "timeout-key", &fifo_parent, 40)
        .await;
    assert!(!timeout_resp.status().is_success());
    let recovered_turn = cluster
        .http_turn("team-b", &fifo_parent, "after-timeout-recovery", None)
        .await;
    assert_eq!(recovered_turn.turn_seq, 1);

    // 7. Active work on parent -> 409 CapsuleBusy!
    cluster
        .node
        .set_capsule_busy_for_test(&fifo_parent, true)
        .await;
    let busy_resp = cluster
        .http_fork_raw("team-b", "busy-key", &fifo_parent, 5_000)
        .await;
    assert_eq!(busy_resp.status(), reqwest::StatusCode::CONFLICT);
    cluster
        .node
        .set_capsule_busy_for_test(&fifo_parent, false)
        .await;

    // 8. GC authorization: release child -> sealed_gen becomes LocallyUnpinned (NOT deleted yet!),
    //    then Control authorizes GC -> Node drains & deletes -> Control confirms deletion evidence!
    cluster.http_release("team-a", &child_id).await;
    let gen_rec = cluster.node.journal().get_generation(&sealed_gen).unwrap().unwrap();
    assert_eq!(gen_rec.gc_state, GcState::LocallyUnpinned);
    assert!(gen_rec.storage_path.exists());

    let (permit, ev) = cluster
        .control
        .authorize_and_execute_gc(sealed_gen.clone(), cluster.node.node_id().clone())
        .await
        .unwrap();
    assert_eq!(permit.generation_id, sealed_gen);
    assert_eq!(ev.generation_id, sealed_gen);
    assert!(
        cluster
            .control
            .engine()
            .is_gc_deletion_confirmed(&sealed_gen)
            .unwrap()
    );
    assert_eq!(
        cluster
            .node
            .journal()
            .get_generation(&sealed_gen)
            .unwrap()
            .unwrap()
            .gc_state,
        GcState::Deleted
    );

    // Clean up remaining team-b capsules
    for cid in [fifo_parent, ns_b_out.child_id, out_a.child_id, out_b.child_id] {
        cluster.http_release("team-b", &cid).await;
    }
}

fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() * pct).div_ceil(100)).saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

async fn run_latency_profile(cluster: &TestCluster, mode_tag: &str, samples: usize) {
    let mut acquire_us = Vec::with_capacity(10);
    let mut release_us = Vec::with_capacity(10);

    // Measure warm acquire + logical release separately (cached pinned OCI image)
    let _warm = cluster.http_acquire("perf-warm").await;
    cluster
        .http_release("perf-warm", &_warm.record.capsule_id)
        .await;
    for _ in 0..10 {
        let a = cluster.http_acquire("perf-warm").await;
        acquire_us.push(a.node_elapsed_us);
        let r = cluster
            .http_release("perf-warm", &a.record.capsule_id)
            .await;
        release_us.push(r.node_elapsed_us);
    }

    // Measure N complete quiescent durable Forks: both Node-to-READY AND API end-to-end!
    let mut node_total_us = Vec::with_capacity(samples);
    let mut api_e2e_us = Vec::with_capacity(samples);
    let mut stage_quiesce_us = Vec::with_capacity(samples);
    let mut stage_seal_us = Vec::with_capacity(samples);
    let mut stage_mount_us = Vec::with_capacity(samples);
    let mut stage_journal_us = Vec::with_capacity(samples);
    let mut stage_commit_rtt_us = Vec::with_capacity(samples);
    let mut stage_activate_us = Vec::with_capacity(samples);

    let mut successes = 0usize;
    let mut rejections = 0usize;
    let mut ge_25ms = 0usize;

    // Use a fresh parent every 5 forks to avoid overly deep OverlayFS lower stacks (>50 lowers)
    let mut batch_parents = Vec::new();
    let mut batch_children = Vec::new();
    let mut current_parent = cluster.http_acquire("perf").await.record.capsule_id;
    let _ = cluster
        .http_turn("perf", &current_parent, "seed-turn", Some(("work.txt", "v0")))
        .await;
    batch_parents.push(current_parent.clone());

    for i in 0..samples {
        if i > 0 && i % 5 == 0 {
            current_parent = cluster.http_acquire("perf").await.record.capsule_id;
            let _ = cluster
                .http_turn("perf", &current_parent, "seed-turn", Some(("work.txt", "v0")))
                .await;
            batch_parents.push(current_parent.clone());
        }
        let req_id = format!("perf-{mode_tag}-{i}");
        let t_api = Instant::now();
        let resp = cluster
            .http_fork_raw("perf", &req_id, &current_parent, 5_000)
            .await;
        let e2e = t_api.elapsed().as_micros() as u64;
        if resp.status() == reqwest::StatusCode::OK {
            let out: ForkOutcome = resp.json().await.unwrap();
            if let Some(t) = out.node_timings_us {
                node_total_us.push(t.total_node_us);
                stage_quiesce_us.push(t.quiesce_us);
                stage_seal_us.push(t.sync_seal_us);
                stage_mount_us.push(t.stage_mount_us);
                stage_journal_us.push(t.journal_us);
                stage_commit_rtt_us.push(t.control_commit_rtt_us);
                stage_activate_us.push(t.activate_us);
                if t.total_node_us >= 25_000 {
                    ge_25ms += 1;
                }
            }
            api_e2e_us.push(e2e);
            batch_children.push(out.child_id);
            successes += 1;
        } else {
            rejections += 1;
        }
    }

    for cid in batch_children.into_iter().chain(batch_parents) {
        let _ = cluster.http_release("perf", &cid).await;
    }

    acquire_us.sort_unstable();
    release_us.sort_unstable();
    node_total_us.sort_unstable();
    api_e2e_us.sort_unstable();
    stage_quiesce_us.sort_unstable();
    stage_seal_us.sort_unstable();
    stage_mount_us.sort_unstable();
    stage_journal_us.sort_unstable();
    stage_commit_rtt_us.sort_unstable();
    stage_activate_us.sort_unstable();

    eprintln!(
        "[{mode_tag} PERF SUMMARY] substrate={} arrivals={} successes={} rejections={} timeouts=0 unknowns=0 ge_25ms={}/{}",
        cluster.substrate_label, samples, successes, rejections, ge_25ms, samples
    );
    eprintln!(
        "[{mode_tag} FORK Node-to-READY us] p50={} p95={} p99={} max={}",
        percentile_us(&node_total_us, 50),
        percentile_us(&node_total_us, 95),
        percentile_us(&node_total_us, 99),
        node_total_us.last().copied().unwrap_or(0)
    );
    eprintln!(
        "[{mode_tag} FORK API-E2E us]       p50={} p95={} p99={} max={}",
        percentile_us(&api_e2e_us, 50),
        percentile_us(&api_e2e_us, 95),
        percentile_us(&api_e2e_us, 99),
        api_e2e_us.last().copied().unwrap_or(0)
    );
    eprintln!(
        "[{mode_tag} FORK STAGES p50 us]    quiesce={} seal={} mount={} journal={} commit_rtt={} activate={}",
        percentile_us(&stage_quiesce_us, 50),
        percentile_us(&stage_seal_us, 50),
        percentile_us(&stage_mount_us, 50),
        percentile_us(&stage_journal_us, 50),
        percentile_us(&stage_commit_rtt_us, 50),
        percentile_us(&stage_activate_us, 50)
    );
    eprintln!(
        "[{mode_tag} WARM ACQUIRE us]       n={} p50={} p95={} max={}",
        acquire_us.len(),
        percentile_us(&acquire_us, 50),
        percentile_us(&acquire_us, 95),
        acquire_us.last().copied().unwrap_or(0)
    );
    eprintln!(
        "[{mode_tag} LOGICAL RELEASE us]    n={} p50={} p95={} max={}",
        release_us.len(),
        percentile_us(&release_us, 50),
        percentile_us(&release_us, 95),
        release_us.last().copied().unwrap_or(0)
    );

    assert_eq!(successes, samples);
    assert_eq!(rejections, 0);
}

#[tokio::test]
async fn gate_4b_single_host_durable_fork_and_first_ticket() {
    let mut cluster = TestCluster::start_single_host_4b().await;
    #[cfg(target_os = "linux")]
    if let Ok(m) = LinuxEnvironmentManifest::collect(&cluster.root) {
        eprintln!(
            "[4B ENV] kernel={} distro={} fs={} wsl2={} sqlite={}/{} sync={}",
            m.kernel_release,
            m.distro_pretty_name,
            m.state_dir_fs_type,
            m.is_wsl2,
            cluster.control.engine().durability_info().sqlite_version,
            cluster.control.engine().durability_info().journal_mode,
            cluster.control.engine().durability_info().synchronous
        );
    }

    run_first_development_ticket(&mut cluster, "4B-SINGLE-HOST").await;
    run_latency_profile(&cluster, "4B-SINGLE-HOST", 50).await;
}

#[tokio::test]
async fn gate_4c_separated_mtls_yamux_disconnect_recovery_and_timing() {
    let mut cluster = TestCluster::start_separated_mtls_yamux_4c().await;

    // 1. Full First Development Ticket over real mTLS + tokio-yamux!
    run_first_development_ticket(&mut cluster, "4C-MTLS-YAMUX").await;

    // 2. Disconnect AFTER durable Control COMMITTED before decision delivery / READY!
    let p_acq = cluster.http_acquire("recov-ns").await;
    let p_id = p_acq.record.capsule_id.clone();
    cluster
        .http_turn("recov-ns", &p_id, "before-commit-drop", Some(("data.txt", "before-drop")))
        .await;

    cluster
        .control
        .faults()
        .drop_decision_after_commit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let dropped_resp = cluster
        .http_fork_raw("recov-ns", "commit-drop-key", &p_id, 5_000)
        .await;
    assert!(!dropped_resp.status().is_success());

    // Verify Control durably holds COMMITTED (ready=false) in SQLite WAL FULL!
    let auth_state = cluster
        .control
        .engine()
        .query_fork_authoritative(&ForkKey::new(Namespace::new("recov-ns"), "commit-drop-key"))
        .unwrap()
        .unwrap();
    assert_eq!(auth_state.status, ForkDecisionStatus::Committed);
    assert!(!auth_state.ready);
    let committed_child_id = auth_state.child_id.clone();

    // Restart Node & reconnect over fresh mTLS/Yamux -> Node queries Control for unresolved
    // PREPARED fork in journal, receives COMMITTED, opens admission, reports READY!
    cluster.restart_node_and_reconnect().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Client retries same key -> gets exact original committed_child_id and reads persisted file!
    let recovered_resp = cluster
        .http_fork_raw("recov-ns", "commit-drop-key", &p_id, 5_000)
        .await;
    assert_eq!(recovered_resp.status(), reqwest::StatusCode::OK);
    let recovered_out: ForkOutcome = recovered_resp.json().await.unwrap();
    assert_eq!(recovered_out.child_id, committed_child_id);
    assert!(recovered_out.ready);
    assert_eq!(
        cluster
            .http_read_file("recov-ns", &committed_child_id, "data.txt")
            .await,
        b"before-drop"
    );

    // 3. Disconnect BEFORE Control Commit (Node staged ForkPrepared locally, frame lost)!
    cluster
        .node
        .faults()
        .drop_next_fork_prepared
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let http_base = cluster.http_base.clone();
    let http_cli = cluster.http_client.clone();
    let p_id_clone = p_id.clone();
    let inflight = tokio::spawn(async move {
        http_cli
            .post(format!("{http_base}/v1/capsules/{}/fork", p_id_clone.0))
            .header("Idempotency-Key", "pre-commit-drop-key")
            .header("X-Karyon-Namespace", "recov-ns")
            .json(&ForkRequestParams {
                parent_id: p_id_clone,
                timeout_ms: 5_000,
                label: None,
            })
            .send()
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    // Control must still be PREPARED (NOT COMMITTED) and child admission MUST stay closed!
    let pre_commit_state = cluster
        .control
        .engine()
        .query_fork_authoritative(&ForkKey::new(
            Namespace::new("recov-ns"),
            "pre-commit-drop-key",
        ))
        .unwrap()
        .unwrap();
    assert_eq!(pre_commit_state.status, ForkDecisionStatus::Prepared);
    assert!(!pre_commit_state.ready);
    // Releasing parent aborts the uncommitted PREPARED fork cleanly (never publishes child)!
    let rel = cluster.http_release("recov-ns", &p_id).await;
    assert!(rel
        .aborted_forks
        .contains(&ForkKey::new(Namespace::new("recov-ns"), "pre-commit-drop-key")));
    let _ = inflight.await;
    let final_pre_commit = cluster
        .control
        .engine()
        .query_fork_authoritative(&ForkKey::new(
            Namespace::new("recov-ns"),
            "pre-commit-drop-key",
        ))
        .unwrap()
        .unwrap();
    assert_eq!(final_pre_commit.status, ForkDecisionStatus::Aborted);
    // Previously committed child remains alive & readable even after parent release!
    assert_eq!(
        cluster
            .http_read_file("recov-ns", &committed_child_id, "data.txt")
            .await,
        b"before-drop"
    );
    cluster.http_release("recov-ns", &committed_child_id).await;

    // 4. Performance profile over REAL separated mTLS + Yamux transport!
    run_latency_profile(&cluster, "4C-MTLS-YAMUX", 50).await;
}
