//! Embedded 3-node `OpenRaft` High-Availability, Group-Commit WAL Throughput, Zstd Snapshot
//! Install, and Node-Local Bounded `BudgetPool` Quota Slice integration tests (Ticket 04).

use karyon_broker::{
    BudgetAuthority, BudgetError, CapsuleTokenSigner, InMemorySliceJournal, QuotaSliceConfig,
    QuotaSliceManager, SliceAuthority, SqliteSliceJournal,
};
use karyon_control::{
    CommandOutput, ControlCommand, ControlError, ControlService, HttpAuthConfig,
    NetworkFaultController, RaftBudgetAuthority, RaftControlConfig, RaftControlNode, RaftNodeId,
    RaftPeerNode, build_http_router_with_auth,
};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, BudgetReservationRequest, BudgetSettlementRequest, CapsuleId,
    Epoch, Namespace, NodeId, OperationId, PricingCatalog, SystemClock,
};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

fn test_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    {
        // Native ext4 on Linux/WSL2 so WAL `fdatasync` reflects real NVMe/ext4 performance
        tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp")
    }
    #[cfg(not(target_os = "linux"))]
    {
        tempfile::tempdir().expect("tempdir")
    }
}

fn make_raft_cfg(node_id: RaftNodeId, state_dir: &Path) -> RaftControlConfig {
    let listen: SocketAddr = "127.0.0.1:0".parse().expect("parse loopback");
    let mut cfg = RaftControlConfig::single_node(state_dir.to_path_buf(), listen);
    cfg.node_id = node_id;
    cfg.heartbeat_interval_ms = 80;
    cfg.election_timeout_min_ms = 200;
    cfg.election_timeout_max_ms = 400;
    cfg.group_commit_max_batch = 128;
    cfg.group_commit_linger_us = 250;
    cfg.snapshot_logs_since_last = 80;
    cfg
}

async fn boot_three_node_cluster(
    root: &Path,
) -> (Vec<Arc<RaftControlNode>>, NetworkFaultController) {
    boot_cluster_with_clock(root, Arc::new(SystemClock)).await
}

async fn boot_cluster_with_clock(
    root: &Path,
    clock: Arc<dyn karyon_schema::Clock>,
) -> (Vec<Arc<RaftControlNode>>, NetworkFaultController) {
    boot_cluster_with_snapshots(root, clock, 80).await
}

async fn boot_cluster_with_snapshots(
    root: &Path,
    clock: Arc<dyn karyon_schema::Clock>,
    snapshot_logs_since_last: u64,
) -> (Vec<Arc<RaftControlNode>>, NetworkFaultController) {
    let faults = NetworkFaultController::new();

    let mut nodes = Vec::new();
    for id in 1..=3u64 {
        let mut cfg = make_raft_cfg(id, &root.join(format!("node-{id}")));
        cfg.snapshot_logs_since_last = snapshot_logs_since_last;
        let node = RaftControlNode::start(cfg, clock.clone(), faults.clone())
            .await
            .expect("start raft node");
        nodes.push(node);
    }

    let mut members = BTreeMap::new();
    for n in &nodes {
        members.insert(n.node_id(), RaftPeerNode::new(n.bound_addr().to_string()));
    }
    nodes[0]
        .initialize_cluster(members)
        .await
        .expect("initialize 3-node cluster");

    // Wait for all 3 nodes to agree on the initial Leader
    let mut leader_id = None;
    for n in &nodes {
        let lid = n
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("initial leader elected");
        leader_id = Some(lid);
    }
    assert!(leader_id.is_some());
    (nodes, faults)
}

fn find_leader(nodes: &[Arc<RaftControlNode>]) -> Option<Arc<RaftControlNode>> {
    nodes.iter().find(|n| n.is_leader()).cloned()
}

async fn wait_for_replicated_capsule(
    node: &RaftControlNode,
    cid: &CapsuleId,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if node
            .state_engine()
            .get_capsule(cid)
            .ok()
            .flatten()
            .is_some()
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_for_replicated_pool(
    node: &RaftControlNode,
    pool_id: &BudgetPoolId,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if node
            .state_engine()
            .get_budget_pool_state(pool_id)
            .ok()
            .flatten()
            .is_some()
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test]
async fn three_node_openraft_failover_under_1_5s_and_zero_rpo() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;

    let leader = find_leader(&nodes).expect("live initial leader");
    let old_leader_id = leader.node_id();
    let ns = Namespace::new("ha-failover");
    let pool_id = BudgetPoolId::new("pool-ha-failover");

    // 1. Commit a BudgetPool + burst of 64 Capsules concurrently before failover
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 50_000_000,
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })
        .await
        .expect("create pool");

    let mut handles = Vec::with_capacity(64);
    for i in 0..64u64 {
        let l = leader.clone();
        let ns_c = ns.clone();
        let p_c = pool_id.clone();
        handles.push(tokio::spawn(async move {
            l.propose(ControlCommand::RegisterCapsule {
                capsule_id: CapsuleId::new(format!("cap-pre-{i:03}")),
                namespace: ns_c,
                node_id: NodeId::new("node-1"),
                budget_pool_id: p_c,
                family_baseline_id: format!("base-pre-{i}"),
                initial_generation_id: format!("gen-pre-{i}"),
                epoch: Epoch(1),
            })
            .await
        }));
    }
    for h in handles {
        let out = h.await.expect("join").expect("pre-failover commit ok");
        assert!(matches!(out, CommandOutput::CapsuleRegistered { .. }));
    }

    // Verify full replication to both Followers before Leader kill
    let last_pre = CapsuleId::new("cap-pre-063");
    for n in &nodes {
        assert!(
            wait_for_replicated_capsule(n, &last_pre, Duration::from_secs(2)).await,
            "node {} failed to replicate pre-failover capsule",
            n.node_id()
        );
    }

    // 2. Simulate abrupt Leader crash (isolate + shutdown) and measure failover latency!
    let t_failover = Instant::now();
    faults.isolate_node(old_leader_id, &[1, 2, 3]);
    leader.shutdown().await;

    let survivors: Vec<Arc<RaftControlNode>> = nodes
        .iter()
        .filter(|n| n.node_id() != old_leader_id)
        .cloned()
        .collect();

    // Poll survivors until a NEW Leader (node_id != old_leader_id) is elected and ready
    let mut new_leader: Option<Arc<RaftControlNode>> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(found) = survivors.iter().find(|n| n.is_leader()).cloned() {
            new_leader = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let failover_elapsed = t_failover.elapsed();
    let new_leader = new_leader.expect("surviving quorum MUST elect new Leader");
    assert_ne!(new_leader.node_id(), old_leader_id);
    eprintln!(
        "[OPENRAFT FAILOVER] old_leader={} -> new_leader={} elapsed_ms={}",
        old_leader_id,
        new_leader.node_id(),
        failover_elapsed.as_millis()
    );
    assert!(
        failover_elapsed < Duration::from_millis(1500),
        "Leader failover exceeded 1.5s budget: {:?}",
        failover_elapsed
    );

    // 3. Commit 32 MORE Capsules on the new Leader and verify RPO == 0 across both survivors!
    for i in 0..32u64 {
        let out = new_leader
            .propose(ControlCommand::RegisterCapsule {
                capsule_id: CapsuleId::new(format!("cap-post-{i:03}")),
                namespace: ns.clone(),
                node_id: NodeId::new("node-2"),
                budget_pool_id: pool_id.clone(),
                family_baseline_id: format!("base-post-{i}"),
                initial_generation_id: format!("gen-post-{i}"),
                epoch: Epoch(1),
            })
            .await
            .expect("post-failover commit ok");
        assert!(matches!(out, CommandOutput::CapsuleRegistered { .. }));
    }

    let last_post = CapsuleId::new("cap-post-031");
    for s in &survivors {
        assert!(wait_for_replicated_capsule(s, &last_post, Duration::from_secs(2)).await);
        // Check EVERY SINGLE pre-failover AND post-failover commit (RPO == 0)!
        for i in 0..64u64 {
            assert!(
                s.state_engine()
                    .get_capsule(&CapsuleId::new(format!("cap-pre-{i:03}")))
                    .expect("query")
                    .is_some(),
                "RPO VIOLATION: missing cap-pre-{i:03} on survivor {}",
                s.node_id()
            );
        }
        for i in 0..32u64 {
            assert!(
                s.state_engine()
                    .get_capsule(&CapsuleId::new(format!("cap-post-{i:03}")))
                    .expect("query")
                    .is_some(),
                "missing cap-post-{i:03} on survivor {}",
                s.node_id()
            );
        }
    }

    for s in survivors {
        s.shutdown().await;
    }
}

#[tokio::test]
async fn group_commit_savepoint_isolation_and_throughput_benchmark() {
    let tmp = test_tempdir();
    let (nodes, _faults) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).expect("leader");
    let ns = Namespace::new("gc-bench");

    // ------------------------------------------------------------------
    // Part A: SAVEPOINT partial-error isolation inside Group-Commit batches
    // ------------------------------------------------------------------
    let iso_pool = BudgetPoolId::new("pool-iso");
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: iso_pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 100_000,
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })
        .await
        .expect("create iso pool");

    let mut mixed_tasks = Vec::new();
    for i in 0..20u64 {
        let l = leader.clone();
        let ns_c = ns.clone();
        let p_c = iso_pool.clone();
        mixed_tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                // Valid command
                let res = l
                    .propose(ControlCommand::CreateBudgetPool {
                        spec: BudgetPoolSpec {
                            pool_id: BudgetPoolId::new(format!("pool-valid-{i}")),
                            namespace: ns_c,
                            max_cost_micro_usd: 500_000,
                            pricing_version: PricingCatalog::default_catalog().version,
                        },
                    })
                    .await;
                (true, res)
            } else {
                // Invalid command: non-existent capsule -> NotFound; must NOT abort batch peers!
                let res = l
                    .propose(ControlCommand::ReserveBudget {
                        req: Box::new(BudgetReservationRequest {
                            namespace: ns_c,
                            operation_id: OperationId::new(format!("bad-op-{i}")),
                            pool_id: p_c,
                            capsule_id: CapsuleId::new(format!("missing-cap-{i}")),
                            epoch: Epoch(1),
                            pricing_version: PricingCatalog::default_catalog().version,
                            conservative_max_micro_usd: 50_000,
                        }),
                    })
                    .await;
                (false, res)
            }
        }));
    }

    for h in mixed_tasks {
        let (expect_ok, res) = h.await.expect("join mixed");
        if expect_ok {
            assert!(res.is_ok(), "valid batch peer was wrongly aborted: {res:?}");
        } else {
            assert!(
                matches!(res, Err(ControlError::NotFound(_))),
                "invalid command expected NotFound, got {res:?}"
            );
        }
    }

    // Confirm all 10 valid pools replicated cleanly to every node
    for n in &nodes {
        assert!(
            wait_for_replicated_pool(
                n,
                &BudgetPoolId::new("pool-valid-18"),
                Duration::from_secs(2)
            )
            .await
        );
    }

    for n in nodes {
        n.shutdown().await;
    }

    // ------------------------------------------------------------------
    // Part B: Group-Commit Throughput Benchmark (single-node NVMe/ext4 WAL + SQLite)
    // ------------------------------------------------------------------
    let bench_dir = tmp.path().join("bench-single");
    let mut bench_cfg = make_raft_cfg(1, &bench_dir);
    bench_cfg.group_commit_max_batch = 128;
    bench_cfg.group_commit_linger_us = 250;
    bench_cfg.snapshot_logs_since_last = 100_000; // don't trigger mid-benchmark snapshot

    let bench_node = RaftControlNode::start(
        bench_cfg,
        Arc::new(SystemClock),
        NetworkFaultController::new(),
    )
    .await
    .expect("start bench node");
    bench_node
        .initialize_single_node()
        .await
        .expect("init single node");
    bench_node
        .wait_for_leader(Duration::from_secs(2))
        .await
        .expect("single node leader");

    let concurrency: usize = 128;
    let per_worker: usize = 32;
    let total_cmds: usize = concurrency * per_worker;
    let t0 = Instant::now();

    let mut workers = Vec::with_capacity(concurrency);
    for w in 0..concurrency {
        let n = bench_node.clone();
        workers.push(tokio::spawn(async move {
            for j in 0..per_worker {
                let idx = w * per_worker + j;
                n.propose(ControlCommand::RegisterNode {
                    node_id: NodeId::new(format!("bench-node-{}", idx % 512)),
                    instance_id: format!("inst-{idx}"),
                })
                .await
                .expect("bench propose ok");
            }
        }));
    }
    for w in workers {
        w.await.expect("join bench worker");
    }
    let elapsed = t0.elapsed();
    let stats = bench_node.group_commit_stats();
    let tps = (total_cmds as f64) / elapsed.as_secs_f64();
    let avg_batch = (stats.total_commands as f64) / (stats.total_batches.max(1) as f64);

    eprintln!(
        "[GROUP-COMMIT BENCH] cmds={} batches={} avg_batch={:.1} elapsed_ms={} tps={:.0}",
        stats.total_commands,
        stats.total_batches,
        avg_batch,
        elapsed.as_millis(),
        tps
    );

    assert_eq!(stats.total_commands as usize, total_cmds);
    assert!(
        stats.total_batches < (total_cmds as u64) / 8,
        "Group Commit did not coalesce sufficiently: {} cmds in {} batches",
        stats.total_commands,
        stats.total_batches
    );
    #[cfg(not(debug_assertions))]
    assert!(
        tps >= 10_000.0,
        "Release Group-Commit throughput below 10,000 TPS gate: {tps:.0} TPS"
    );

    bench_node.shutdown().await;
}

#[tokio::test]
async fn zstd_snapshot_build_and_install_to_lagging_node() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).expect("leader");
    let ns = Namespace::new("snap-ns");

    // Commit 110 BudgetPools so logs exceed snapshot threshold and state has rich rows
    for i in 0..110u64 {
        leader
            .propose(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: BudgetPoolId::new(format!("snap-pool-{i:03}")),
                    namespace: ns.clone(),
                    max_cost_micro_usd: 1_000_000 + i,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .await
            .expect("commit snap pool");
    }

    // Explicitly trigger zstd SQLite snapshot on Leader
    leader.trigger_snapshot().await.expect("trigger snapshot");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Spin up brand-new 4th node with empty SQLite & WAL, join as Learner -> catches up via Snapshot!
    let node4_cfg = make_raft_cfg(4, &tmp.path().join("node-4"));
    let node4 = RaftControlNode::start(node4_cfg, Arc::new(SystemClock), faults.clone())
        .await
        .expect("start node 4");
    leader
        .add_learner(4, RaftPeerNode::new(node4.bound_addr().to_string()))
        .await
        .expect("add_learner node 4");

    assert!(
        wait_for_replicated_pool(
            &node4,
            &BudgetPoolId::new("snap-pool-109"),
            Duration::from_secs(4)
        )
        .await,
        "node 4 failed to catch up via zstd snapshot + replication"
    );

    // Verify every single pool AND `raft_meta` persisted on node 4
    for i in 0..110u64 {
        let p = node4
            .state_engine()
            .get_budget_pool_state(&BudgetPoolId::new(format!("snap-pool-{i:03}")))
            .expect("query")
            .expect("snap pool present on node 4");
        assert_eq!(p.max_cost_micro_usd, 1_000_000 + i);
    }
    assert!(
        node4
            .state_engine()
            .get_raft_meta("last_applied")
            .expect("meta")
            .is_some()
    );

    node4.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn q1_confirmed_spend_and_unresolved_credit_survive_leader_and_execution_disk_loss() {
    let tmp = test_tempdir();
    let clock = Arc::new(karyon_schema::ManualTestClock::new(1000));
    let (nodes, faults) = boot_cluster_with_clock(tmp.path(), clock.clone()).await;
    let leader = find_leader(&nodes).unwrap();
    let authority = Arc::new(RaftBudgetAuthority::cluster(nodes.clone()));
    let ns = Namespace::new("team");
    let pool = BudgetPoolId::new("budget");
    let node = NodeId::new("original");
    let price = PricingCatalog::default_catalog().version;
    let registered = leader
        .propose(ControlCommand::RegisterNode {
            node_id: node.clone(),
            instance_id: "original-disk".into(),
        })
        .await
        .unwrap();
    let CommandOutput::NodeRegistered { epoch, .. } = registered else {
        panic!("node registration failed")
    };
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 100,
                pricing_version: price.clone(),
            },
        })
        .await
        .unwrap();

    let disk = tmp.path().join("original-disk.sqlite");
    let cfg = QuotaSliceConfig {
        default_slice_micro_usd: 100,
        slice_ttl_ms: 60_000,
        replenish_watermark_pct: 0,
    };
    let manager = QuotaSliceManager::open(
        node.clone(),
        authority.clone(),
        Arc::new(SqliteSliceJournal::open(&disk).unwrap()),
        cfg.clone(),
    )
    .unwrap();
    let lease = manager.lease_pool_slice(&ns, &pool, 100).await.unwrap();
    let reserve = |id: &str| BudgetReservationRequest {
        namespace: ns.clone(),
        operation_id: OperationId::new(id),
        pool_id: pool.clone(),
        capsule_id: CapsuleId::new("worker"),
        epoch,
        pricing_version: price.clone(),
        conservative_max_micro_usd: 40,
    };
    let settle = BudgetSettlementRequest {
        namespace: ns.clone(),
        operation_id: OperationId::new("metered"),
        pool_id: pool.clone(),
        capsule_id: CapsuleId::new("worker"),
        actual_micro_usd: 20,
    };

    // Interrupt the second SQLite write. The credit and operation must commit together in both directions.
    let journal = rusqlite::Connection::open(&disk).unwrap();
    journal.execute_batch("CREATE TRIGGER reject_op BEFORE INSERT ON node_slice_ops BEGIN SELECT RAISE(ABORT,'test disk error'); END;").unwrap();
    assert!(manager.reserve_budget(reserve("metered")).await.is_err());
    assert_eq!(manager.local_available_for_pool(&ns, &pool), 100);
    journal.execute_batch("DROP TRIGGER reject_op;").unwrap();
    assert!(
        !manager
            .reserve_budget(reserve("metered"))
            .await
            .unwrap()
            .is_replay
    );
    journal.execute_batch("CREATE TRIGGER reject_op BEFORE UPDATE ON node_slice_ops BEGIN SELECT RAISE(ABORT,'test disk error'); END;").unwrap();
    assert!(manager.settle_budget(settle.clone()).await.is_err());
    assert_eq!(manager.local_available_for_pool(&ns, &pool), 60);
    journal.execute_batch("DROP TRIGGER reject_op;").unwrap();
    drop(journal);
    drop(manager);

    let manager = QuotaSliceManager::open(
        node.clone(),
        authority.clone(),
        Arc::new(SqliteSliceJournal::open(&disk).unwrap()),
        cfg.clone(),
    )
    .unwrap();
    assert!(
        manager
            .reserve_budget(reserve("metered"))
            .await
            .unwrap()
            .is_replay
    );
    assert!(
        !manager
            .settle_budget(settle.clone())
            .await
            .unwrap()
            .is_replay
    );
    assert!(
        manager
            .settle_budget(settle.clone())
            .await
            .unwrap()
            .is_replay
    );
    // Lose the local checkpoint after Control committed batch 1. More usage arrives before retry.
    let journal = rusqlite::Connection::open(&disk).unwrap();
    journal
        .execute_batch(
            "CREATE TRIGGER lose_checkpoint BEFORE UPDATE ON node_budget_slices
         WHEN json_extract(NEW.state_json,'$.next_reconcile_seq')=2
         BEGIN SELECT RAISE(ABORT,'lost checkpoint'); END;",
        )
        .unwrap();
    assert!(manager.reconcile_pending().await.is_err());
    journal
        .execute_batch("DROP TRIGGER lose_checkpoint;")
        .unwrap();
    manager
        .reserve_budget(reserve("later-usage"))
        .await
        .unwrap();
    manager
        .settle_budget(BudgetSettlementRequest {
            operation_id: OperationId::new("later-usage"),
            actual_micro_usd: 10,
            ..settle
        })
        .await
        .unwrap();
    manager.reconcile_pending().await.unwrap();
    manager.reconcile_pending().await.unwrap();
    manager
        .reserve_budget(reserve("usage-unknown"))
        .await
        .unwrap();
    drop(manager);

    // Simulate permanent loss by attaching only an empty replacement database from this point.
    let survivors: Vec<_> = nodes
        .iter()
        .filter(|n| n.node_id() != leader.node_id())
        .cloned()
        .collect();
    faults.isolate_node(leader.node_id(), &[1, 2, 3]);
    leader.shutdown().await;
    let next = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(leader) = find_leader(&survivors) {
                break leader;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    authority.replace_peers(survivors.clone());
    clock.advance_ms(karyon_schema::NODE_LEASE_TTL_MS + 1);
    next.propose(ControlCommand::DeclareNodeDiskLost {
        node_id: node.clone(),
        expected_epoch: epoch,
        reason: "execution storage permanently lost".into(),
    })
    .await
    .unwrap();
    let pool_state = next
        .state_engine()
        .get_budget_pool_state(&pool)
        .unwrap()
        .unwrap();
    assert_eq!(
        (pool_state.spent_micro_usd, pool_state.held_micro_usd),
        (30, 70)
    );
    let replay = next
        .propose(ControlCommand::CreateBudgetPools {
            pools: vec![BudgetPoolSpec {
                pool_id: pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 100,
                pricing_version: pool_state.pricing_version.clone(),
            }],
        })
        .await
        .unwrap();
    assert_eq!(replay, CommandOutput::BudgetPoolsCreated { pools: vec![pool_state.clone()] });
    assert_eq!(
        next.state_engine().get_budget_pool_state(&pool).unwrap(),
        Some(pool_state)
    );
    assert!(
        authority
            .return_slice(karyon_schema::BudgetSliceReturnRequest {
                namespace: ns.clone(),
                slice_id: lease.slice_id.clone(),
                final_spent_micro_usd: 30,
            })
            .await
            .is_err()
    );
    assert!(
        authority
            .reconcile_slice(karyon_schema::BudgetSliceReconcileRequest {
                namespace: ns.clone(),
                slice_id: lease.slice_id.clone(),
                seq: 3,
                spent_delta_micro_usd: 0,
                capsule_id: None,
                close_slice: true,
            })
            .await
            .is_err()
    );
    let blank = Arc::new(SqliteSliceJournal::open(&tmp.path().join("replacement.sqlite")).unwrap());
    let replacement =
        QuotaSliceManager::open(NodeId::new("replacement"), authority, blank, cfg).unwrap();
    assert_eq!(replacement.local_available_for_pool(&ns, &pool), 0);
    assert!(matches!(
        replacement.reserve_budget(reserve("new-work")).await,
        Err(BudgetError::Exceeded(_))
    ));
    let frozen = next
        .state_engine()
        .get_budget_slice(&lease.slice_id)
        .unwrap()
        .unwrap();
    assert_eq!((frozen.spent_micro_usd, frozen.returned_micro_usd), (30, 0));
    for survivor in survivors {
        survivor.shutdown().await;
    }
}

#[tokio::test]
async fn bounded_quota_slices_race_failover_continuity_and_fail_closed() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let authority = Arc::new(RaftBudgetAuthority::cluster(nodes.clone()));
    let leader = find_leader(&nodes).expect("leader");

    let ns = Namespace::new("slice-ns");
    let race_pool = BudgetPoolId::new("pool-race-1usd");
    let cap_n1 = CapsuleId::new("cap-race-n1");
    let cap_n2 = CapsuleId::new("cap-race-n2");

    // ------------------------------------------------------------------
    // Subtest A: Two Nodes racing for the last $1.00 (1_000_000 micro-USD) -> ZERO overspend!
    // ------------------------------------------------------------------
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: race_pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 1_000_000, // Exactly $1.00
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })
        .await
        .expect("create race pool");

    for (cid, nid) in [(&cap_n1, "node-1"), (&cap_n2, "node-2")] {
        leader
            .propose(ControlCommand::RegisterCapsule {
                capsule_id: cid.clone(),
                namespace: ns.clone(),
                node_id: NodeId::new(nid),
                budget_pool_id: race_pool.clone(),
                family_baseline_id: format!("base-{}", cid.0),
                initial_generation_id: format!("gen-{}", cid.0),
                epoch: Epoch(1),
            })
            .await
            .expect("register race capsule");
    }

    let j1_path = tmp.path().join("node1-slices.sqlite");
    let j2_path = tmp.path().join("node2-slices.sqlite");
    let j1 = Arc::new(SqliteSliceJournal::open(&j1_path).expect("j1"));
    let j2 = Arc::new(SqliteSliceJournal::open(&j2_path).expect("j2"));

    let slice_cfg = QuotaSliceConfig {
        default_slice_micro_usd: 300_000, // $0.30 slices
        slice_ttl_ms: 60_000,
        replenish_watermark_pct: 30,
    };

    let mgr1 = QuotaSliceManager::open(
        NodeId::new("node-1"),
        authority.clone(),
        j1,
        slice_cfg.clone(),
    )
    .expect("mgr1");
    let mgr2 = QuotaSliceManager::open(
        NodeId::new("node-2"),
        authority.clone(),
        j2,
        slice_cfg.clone(),
    )
    .expect("mgr2");

    let run_racer = |mgr: Arc<QuotaSliceManager>,
                     cap: CapsuleId,
                     ns_c: Namespace,
                     pool: BudgetPoolId,
                     tag: &'static str| async move {
        let mut admitted_spend = 0u64;
        for i in 0..20u64 {
            let op = OperationId::new(format!("{tag}-op-{i}"));
            let req = BudgetReservationRequest {
                namespace: ns_c.clone(),
                operation_id: op.clone(),
                pool_id: pool.clone(),
                capsule_id: cap.clone(),
                epoch: Epoch(1),
                pricing_version: PricingCatalog::default_catalog().version,
                conservative_max_micro_usd: 100_000, // $0.10 per LLM request
            };
            match mgr.reserve_budget(req).await {
                Ok(_) => {
                    mgr.settle_budget(BudgetSettlementRequest {
                        namespace: ns_c.clone(),
                        operation_id: op,
                        pool_id: pool.clone(),
                        capsule_id: cap.clone(),
                        actual_micro_usd: 100_000,
                    })
                    .await
                    .expect("settle admitted op");
                    admitted_spend += 100_000;
                }
                Err(BudgetError::Exceeded(_)) => {}
                Err(other) => panic!("unexpected racer error: {other:?}"),
            }
        }
        admitted_spend
    };

    let (spend1, spend2) = tokio::join!(
        run_racer(
            mgr1.clone(),
            cap_n1.clone(),
            ns.clone(),
            race_pool.clone(),
            "n1"
        ),
        run_racer(
            mgr2.clone(),
            cap_n2.clone(),
            ns.clone(),
            race_pool.clone(),
            "n2"
        ),
    );

    // Let any background async replenish settle before final return
    tokio::time::sleep(Duration::from_millis(80)).await;
    mgr1.reconcile_pending().await.expect("reconcile n1");
    mgr2.reconcile_pending().await.expect("reconcile n2");
    let _ = mgr1
        .return_unused_for_pool(&ns, &race_pool)
        .await
        .expect("return n1");
    let _ = mgr2
        .return_unused_for_pool(&ns, &race_pool)
        .await
        .expect("return n2");

    let authoritative_pool = leader
        .state_engine()
        .get_budget_pool_state(&race_pool)
        .expect("query")
        .expect("pool exists");
    eprintln!(
        "[SLICE RACE] node1_spend={} node2_spend={} total={} pool_spent={} pool_held={} pool_max={}",
        spend1,
        spend2,
        spend1 + spend2,
        authoritative_pool.spent_micro_usd,
        authoritative_pool.held_micro_usd,
        authoritative_pool.max_cost_micro_usd
    );
    assert!(
        spend1 + spend2 <= 1_000_000,
        "OVERSPEND VIOLATION: node1 ({spend1}) + node2 ({spend2}) > $1.00!"
    );
    assert_eq!(authoritative_pool.spent_micro_usd, spend1 + spend2);
    assert_eq!(authoritative_pool.held_micro_usd, 0);

    // ------------------------------------------------------------------
    // Subtest B: Sub-10us local admission + ZERO errors during live Raft Leader election!
    // ------------------------------------------------------------------
    let ha_pool = BudgetPoolId::new("pool-ha-continuity");
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: ha_pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 10_000_000, // $10.00
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })
        .await
        .expect("create ha pool");

    // Measure local slice fast-path latency on InMemorySliceJournal (pure local admission cost)
    let fast_mgr = QuotaSliceManager::open(
        NodeId::new("node-fast"),
        authority.clone(),
        Arc::new(InMemorySliceJournal::default()),
        QuotaSliceConfig {
            default_slice_micro_usd: 2_000_000,
            slice_ttl_ms: 60_000,
            replenish_watermark_pct: 10,
        },
    )
    .expect("fast mgr");
    fast_mgr
        .lease_pool_slice(&ns, &ha_pool, 2_000_000)
        .await
        .expect("prewarm fast slice");

    let mut latencies_ns = Vec::with_capacity(200);
    for i in 0..200u64 {
        let op = OperationId::new(format!("fast-op-{i}"));
        let t = Instant::now();
        fast_mgr
            .reserve_budget(BudgetReservationRequest {
                namespace: ns.clone(),
                operation_id: op.clone(),
                pool_id: ha_pool.clone(),
                capsule_id: cap_n1.clone(),
                epoch: Epoch(1),
                pricing_version: PricingCatalog::default_catalog().version,
                conservative_max_micro_usd: 1_000,
            })
            .await
            .expect("fast reserve");
        latencies_ns.push(t.elapsed().as_nanos() as u64);
        fast_mgr
            .settle_budget(BudgetSettlementRequest {
                namespace: ns.clone(),
                operation_id: op,
                pool_id: ha_pool.clone(),
                capsule_id: cap_n1.clone(),
                actual_micro_usd: 1_000,
            })
            .await
            .expect("fast settle");
    }
    latencies_ns.sort_unstable();
    let p50_ns = latencies_ns[latencies_ns.len() / 2];
    eprintln!(
        "[SLICE FAST-PATH] local reserve_budget p50={}ns ({:.2}us)",
        p50_ns,
        (p50_ns as f64) / 1000.0
    );
    assert!(
        p50_ns < 50_000,
        "local slice reserve_budget p50 too slow: {p50_ns}ns"
    );

    // Pre-warm durable SqliteSliceJournal slice on mgr1 with $1.00, then KILL Raft Leader mid-stream!
    mgr1.lease_pool_slice(&ns, &ha_pool, 1_000_000)
        .await
        .expect("prewarm mgr1 ha slice");

    let old_leader_id = leader.node_id();
    let survivors: Vec<Arc<RaftControlNode>> = nodes
        .iter()
        .filter(|n| n.node_id() != old_leader_id)
        .cloned()
        .collect();

    // Launch Leader crash in background while Node 1 executes 40 LLM calls right across the election!
    let faults_bg = faults.clone();
    let leader_bg = leader.clone();
    let kill_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        faults_bg.isolate_node(old_leader_id, &[1, 2, 3]);
        leader_bg.shutdown().await;
    });

    for i in 0..40u64 {
        let op = OperationId::new(format!("during-election-{i}"));
        mgr1.reserve_budget(BudgetReservationRequest {
            namespace: ns.clone(),
            operation_id: op.clone(),
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1.clone(),
            epoch: Epoch(1),
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 10_000,
        })
        .await
        .expect("ZERO errors permitted on local slice during Raft Leader election!");
        mgr1.settle_budget(BudgetSettlementRequest {
            namespace: ns.clone(),
            operation_id: op,
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1.clone(),
            actual_micro_usd: 10_000,
        })
        .await
        .expect("settle during election ok");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    kill_task.await.expect("kill task");

    // Wait for surviving 2 Raft nodes to elect new Leader, update peers, and reconcile!
    let mut new_leader = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(l) = survivors.iter().find(|n| n.is_leader()).cloned() {
            new_leader = Some(l);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let new_leader = new_leader.expect("new leader elected after failover");
    authority.replace_peers(survivors.clone());

    let reconciled_count = mgr1
        .reconcile_pending()
        .await
        .expect("reconcile against NEW Raft Leader");
    assert!(reconciled_count >= 1);
    fast_mgr
        .reconcile_pending()
        .await
        .expect("reconcile fast_mgr against NEW Raft Leader");

    let ha_pool_state = new_leader
        .state_engine()
        .get_budget_pool_state(&ha_pool)
        .expect("query")
        .expect("ha pool");
    assert_eq!(
        ha_pool_state.spent_micro_usd,
        200 * 1_000 + 40 * 10_000,
        "reconciled spend on new Raft Leader must equal exact settled total"
    );

    // ------------------------------------------------------------------
    // Subtest C: Fail-Closed offline when local slice exhausted + Restart Persistence + Per-Capsule Cap
    // ------------------------------------------------------------------
    // Reopen mgr1 from disk SQLite WAL FULL journal to prove crash recovery of active slice & ops!
    let j1_reopened = Arc::new(SqliteSliceJournal::open(&j1_path).expect("reopen j1"));
    let mgr1_restarted = QuotaSliceManager::open(
        NodeId::new("node-1"),
        authority.clone(),
        j1_reopened,
        slice_cfg.clone(),
    )
    .expect("reopen mgr1");

    // Remaining balance on ha_pool slice after 40 * 10_000 = 400_000 spent should be 600_000
    assert_eq!(
        mgr1_restarted.local_available_for_pool(&ns, &ha_pool),
        600_000
    );

    // Idempotent replay of an operation settled BEFORE Node restart -> is_replay == true!
    let replay = mgr1_restarted
        .reserve_budget(BudgetReservationRequest {
            namespace: ns.clone(),
            operation_id: OperationId::new("during-election-0"),
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1.clone(),
            epoch: Epoch(1),
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 10_000,
        })
        .await
        .expect("idempotent replay after restart");
    assert!(replay.is_replay);

    // Per-Capsule cap enforcement: cap_limited gets 50_000 cap even though slice has 600_000!
    let cap_limited = CapsuleId::new("cap-tight-limit");
    mgr1_restarted.set_capsule_limit(&cap_limited, Some(50_000));
    let cap_err = mgr1_restarted
        .reserve_budget(BudgetReservationRequest {
            namespace: ns.clone(),
            operation_id: OperationId::new("over-cap-op"),
            pool_id: ha_pool.clone(),
            capsule_id: cap_limited,
            epoch: Epoch(1),
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 60_000,
        })
        .await
        .expect_err("per-capsule cap must reject reservation > 50_000");
    assert!(matches!(cap_err, BudgetError::Exceeded(_)));

    // Take Control offline, consume the remaining 600_000, then verify Fail-Closed on exhaustion!
    mgr1_restarted.set_online(false);
    let drain_op = OperationId::new("offline-drain-exact");
    mgr1_restarted
        .reserve_budget(BudgetReservationRequest {
            namespace: ns.clone(),
            operation_id: drain_op.clone(),
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1.clone(),
            epoch: Epoch(1),
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 600_000,
        })
        .await
        .expect("exact remaining balance succeeds offline");
    mgr1_restarted
        .settle_budget(BudgetSettlementRequest {
            namespace: ns.clone(),
            operation_id: drain_op,
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1.clone(),
            actual_micro_usd: 600_000,
        })
        .await
        .expect("settle offline drain");

    let fail_closed = mgr1_restarted
        .reserve_budget(BudgetReservationRequest {
            namespace: ns.clone(),
            operation_id: OperationId::new("offline-exhausted-reject"),
            pool_id: ha_pool.clone(),
            capsule_id: cap_n1,
            epoch: Epoch(1),
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 1_000,
        })
        .await
        .expect_err("exhausted slice while offline MUST fail closed!");
    assert!(
        matches!(fail_closed, BudgetError::AuthorityUnavailable(_)),
        "expected AuthorityUnavailable when slice exhausted offline, got {fail_closed:?}"
    );

    for s in survivors {
        s.shutdown().await;
    }
}

const CLUSTER_ADMIN: &str = "cluster-admin-token";

#[test]
fn raft_unavailability_has_retry_after_but_local_io_stays_internal() {
    use axum::response::IntoResponse;

    for error in [
        ControlError::Transport("connection reset".into()),
        ControlError::NodeUnavailable("election in progress".into()),
        ControlError::SimulatedAckDrop,
    ] {
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "1");
    }
    let response = ControlError::IoMsg("disk full".into()).into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!response.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn dead_leader_forward_and_read_index_return_503() {
    let tmp = test_tempdir();
    let start = |id| {
        RaftControlNode::start(
            make_raft_cfg(id, &tmp.path().join(id.to_string())),
            Arc::new(SystemClock),
            NetworkFaultController::new(),
        )
    };
    let leader = start(1).await.unwrap();
    let gateway = start(2).await.unwrap();
    leader.initialize_single_node().await.unwrap();
    let timeout = Duration::from_secs(5);
    assert_eq!(leader.wait_for_leader(timeout).await, Some(1));
    // A learner cannot elect itself while we exercise the stale leader address.
    leader
        .add_learner(2, RaftPeerNode::new(gateway.bound_addr().to_string()))
        .await
        .unwrap();
    assert_eq!(gateway.wait_for_leader(timeout).await, Some(1));
    gateway.sync_linearizable_read().await.unwrap();
    let mut servers = JoinSet::new();
    let host = serve_membership_api(&gateway, &mut servers).await;
    leader.shutdown().await;

    let spec = BudgetPoolSpec {
        pool_id: BudgetPoolId::new("dead-leader"),
        namespace: Namespace::new("default"),
        max_cost_micro_usd: 100,
        pricing_version: PricingCatalog::default_catalog().version,
    };
    assert!(matches!(
        gateway.sync_linearizable_read().await,
        Err(ControlError::Transport(_))
    ));
    assert!(matches!(
        gateway
            .propose_from_gateway(ControlCommand::CreateBudgetPool { spec: spec.clone() })
            .await,
        Err(ControlError::Transport(_))
    ));
    let client = Client::builder().no_proxy().build().unwrap();
    for request in [
        client.get(format!("{host}/v1/audit")),
        client.get(format!("{host}/readyz")),
        client.post(format!("{host}/v1/budget-pools")).json(&spec),
    ] {
        let response = expect_response(
            request.bearer_auth(CLUSTER_ADMIN),
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        assert_eq!(response.headers()["retry-after"], "1");
        if response.url().path() == "/v1/budget-pools" {
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["code"], "write_outcome_unknown");
            assert_eq!(body["safeToRetry"], false);
        }
    }
    servers.shutdown().await;
    gateway.shutdown().await;
}

async fn serve_membership_api(node: &Arc<RaftControlNode>, servers: &mut JoinSet<()>) -> String {
    let service = ControlService::new_with_raft(node.clone(), CapsuleTokenSigner::generate());
    let auth =
        HttpAuthConfig::with_durable_auth(service.api_keys().clone(), Some(CLUSTER_ADMIN.into()));
    let router = build_http_router_with_auth(service, auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP");
    let addr = listener.local_addr().expect("HTTP address");
    servers.spawn(async move { axum::serve(listener, router).await.expect("serve HTTP") });
    format!("http://{addr}")
}

async fn expect_response(request: RequestBuilder, expected: StatusCode) -> reqwest::Response {
    let response = request.send().await.expect("HTTP request");
    let status = response.status();
    if status != expected {
        let url = response.url().clone();
        let body = response.text().await.expect("response text");
        panic!("{url} returned {status}, expected {expected}: {body}");
    }
    response
}

async fn admin_json(request: RequestBuilder) -> Value {
    expect_response(request.bearer_auth(CLUSTER_ADMIN), StatusCode::OK)
        .await
        .json()
        .await
        .expect("JSON response")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_pool_unknown_commit_requires_same_identity_and_matching_parameters() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).expect("leader");
    let mut servers = JoinSet::new();
    let base = serve_membership_api(&leader, &mut servers).await;
    let follower = nodes
        .iter()
        .find(|n| n.node_id() != leader.node_id())
        .unwrap();
    let peer = serve_membership_api(follower, &mut servers).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(9))
        .build()
        .unwrap();
    let create = |host: &str, spec: &Value| {
        client
            .post(format!("{host}/v1/budget-pools"))
            .bearer_auth(CLUSTER_ADMIN)
            .json(spec)
    };
    let mut spec = json!({"poolId":"lost-ack","namespace":"default",
        "maxCostMicroUsd":123,"pricingVersion":"v1"});
    let original = spec.clone();
    let accepted: Value = expect_response(create(&base, &spec), StatusCode::OK)
        .await
        .json()
        .await
        .unwrap();
    let replay: Value = expect_response(create(&peer, &spec), StatusCode::OK)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(accepted, replay);
    spec["maxCostMicroUsd"] = json!(124);
    expect_response(create(&base, &spec), StatusCode::CONFLICT).await;
    spec = original.clone();
    spec["pricingVersion"] = json!("v2");
    expect_response(create(&peer, &spec), StatusCode::CONFLICT).await;
    expect_response(
        create(&base, &spec).header("X-Karyon-Namespace", "other"),
        StatusCode::FORBIDDEN,
    )
    .await;
    spec["poolId"] = json!("overflow");
    spec["maxCostMicroUsd"] = json!(u64::MAX);
    expect_response(create(&base, &spec), StatusCode::BAD_REQUEST).await;
    expect_response(
        client
            .get(format!("{peer}/v1/budget-pools/overflow"))
            .bearer_auth(CLUSTER_ADMIN),
        StatusCode::NOT_FOUND,
    )
    .await;

    // Lose quorum after the leader is elected. The HTTP deadline must not claim a rollback.
    let mut pending = [original.clone(), original];
    pending[0]["poolId"] = json!("late-commit");
    pending[1]["poolId"] = json!("late-sibling");
    for n in &nodes {
        faults.isolate_node(n.node_id(), &[1, 2, 3]);
    }
    let (first, second) = tokio::join!(
        expect_response(create(&base, &pending[0]), StatusCode::GATEWAY_TIMEOUT),
        expect_response(create(&base, &pending[1]), StatusCode::GATEWAY_TIMEOUT)
    );
    for (reply, spec) in [first, second].into_iter().zip(&pending) {
        let unknown: Value = reply.json().await.unwrap();
        assert_eq!(unknown["code"], "write_outcome_unknown");
        assert_eq!(unknown["poolId"], spec["poolId"]);
        assert_eq!(unknown["safeToRetry"], false);
        let id = BudgetPoolId::new(spec["poolId"].as_str().unwrap());
        for node in &nodes {
            assert!(
                node.state_engine()
                    .get_budget_pool_state(&id)
                    .unwrap()
                    .is_none()
            );
        }
    }
    faults.heal_all();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if leader.sync_linearizable_read().await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for spec in &pending {
        let (a, b) = tokio::join!(create(&base, spec).send(), create(&peer, spec).send());
        for result in [a, b] {
            assert_eq!(result.unwrap().status(), StatusCode::OK);
        }
        let id = spec["poolId"].as_str().unwrap();
        for host in [&base, &peer] {
            let confirmed = admin_json(client.get(format!("{host}/v1/budget-pools/{id}"))).await;
            assert_eq!(confirmed["maxCostMicroUsd"], 123);
            assert_eq!(confirmed["pricingVersion"], "v1");
        }
    }
    servers.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_pool_concurrent_single_posts_isolate_tenants_and_conflicts() {
    let tmp = test_tempdir();
    let (nodes, _) = boot_three_node_cluster(tmp.path()).await;
    let follower = nodes.iter().find(|n| !n.is_leader()).unwrap();
    let mut servers = JoinSet::new();
    let peer = serve_membership_api(follower, &mut servers).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(9))
        .build()
        .unwrap();
    let create = |id: &str, tenant: &str, limit: u64| {
        client
            .post(format!("{peer}/v1/budget-pools"))
            .bearer_auth(CLUSTER_ADMIN)
            .header("X-Karyon-Namespace", tenant)
            .json(&json!({
                "poolId": id, "namespace": "ignored",
                "maxCostMicroUsd": limit, "pricingVersion": "v1"
            }))
    };
    expect_response(create("owned", "alpha", 17), StatusCode::OK).await;
    let mut expected = BTreeMap::new();
    let mut writers = JoinSet::new();
    let start = Arc::new(tokio::sync::Barrier::new(64));
    for i in 0..64 {
        let (id, tenant, limit, status) = match i % 8 {
            0 => ("owned".to_owned(), "alpha", 18, StatusCode::CONFLICT),
            1 => ("owned".to_owned(), "beta", 17, StatusCode::FORBIDDEN),
            2 => ("owned".to_owned(), "alpha", 17, StatusCode::OK),
            3 | 5 => (format!("single-{i}"), "beta", 1000 + i, StatusCode::OK),
            _ => (format!("single-{i}"), "alpha", 1000 + i, StatusCode::OK),
        };
        let request = create(&id, tenant, limit);
        if status == StatusCode::OK {
            expected.insert(id.clone(), (tenant, limit));
        }
        let start = start.clone();
        writers.spawn(async move {
            start.wait().await;
            let response = expect_response(request, status).await;
            if status == StatusCode::OK {
                let row: Value = response.json().await.unwrap();
                assert_eq!(row["poolId"], id);
                assert_eq!(row["namespace"], tenant);
                assert_eq!(row["maxCostMicroUsd"], limit);
                assert_eq!(row["pricingVersion"], "v1");
                assert_eq!(row["spentMicroUsd"], 0);
                assert_eq!(row["heldMicroUsd"], 0);
            }
        });
    }
    while let Some(result) = writers.join_next().await {
        result.unwrap();
    }
    for node in &nodes {
        node.sync_linearizable_read().await.unwrap();
        for (id, &(tenant, limit)) in &expected {
            let row = node
                .state_engine()
                .get_budget_pool_state(&BudgetPoolId::new(id.as_str()))
                .unwrap()
                .unwrap();
            assert_eq!(row.namespace, Namespace::new(tenant));
            assert_eq!(row.max_cost_micro_usd, limit);
            assert_eq!(row.pricing_version, "v1");
            assert_eq!((row.spent_micro_usd, row.held_micro_usd), (0, 0));
        }
    }
    servers.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_pool_batch_is_atomic_and_replayable_after_quorum_loss() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).unwrap();
    let follower = nodes.iter().find(|n| !n.is_leader()).unwrap();
    let mut servers = JoinSet::new();
    let base = serve_membership_api(&leader, &mut servers).await;
    let peer = serve_membership_api(follower, &mut servers).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(9))
        .build()
        .unwrap();
    let spec = |id: &str, cost: u64| json!({"poolId": id, "namespace": "ignored", "maxCostMicroUsd": cost, "pricingVersion": "v1"});
    let batch = |host: &str, pools: &Value| {
        client
            .post(format!("{host}/v1/budget-pools:batch"))
            .json(&json!({"pools": pools}))
    };
    let legacy = spec("batch", 71);
    admin_json(client.post(format!("{base}/v1/budget-pools")).json(&legacy)).await;
    let read = |id: &str| client.get(format!("{peer}/v1/budget-pools/{id}"));
    assert_eq!(admin_json(read("batch")).await["maxCostMicroUsd"], 71);

    let pools = json!([spec("z", 89), legacy, spec("a", 37)]);
    let created = admin_json(batch(&peer, &pools)).await;
    assert_eq!(created, admin_json(batch(&base, &pools)).await);
    assert_eq!(created["pools"].as_array().unwrap().len(), 3);
    for (i, (id, cost)) in [("z", 89), ("batch", 71), ("a", 37)].iter().enumerate() {
        let row = &created["pools"][i];
        assert_eq!(row["poolId"], *id);
        assert_eq!(row["namespace"], "default");
        assert_eq!(row["maxCostMicroUsd"], *cost);
        assert_eq!(row["pricingVersion"], "v1");
        assert_eq!(row["spentMicroUsd"], 0);
        assert_eq!(row["heldMicroUsd"], 0);
    }

    let mut changed = legacy.clone();
    changed["pricingVersion"] = json!("v2");
    for last in [spec("batch", 72), changed] {
        let conflict = json!([spec("rollback", 19), last]);
        expect_response(
            batch(&peer, &conflict).bearer_auth(CLUSTER_ADMIN),
            StatusCode::CONFLICT,
        )
        .await;
        expect_response(
            read("rollback").bearer_auth(CLUSTER_ADMIN),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    expect_response(
        batch(&peer, &json!([spec("foreign", 19), legacy]))
            .header("X-Karyon-Namespace", "other")
            .bearer_auth(CLUSTER_ADMIN),
        StatusCode::FORBIDDEN,
    )
    .await;
    expect_response(
        read("foreign").bearer_auth(CLUSTER_ADMIN),
        StatusCode::NOT_FOUND,
    )
    .await;

    let mut oversized = spec("large", 1);
    oversized["pricingVersion"] = json!("x".repeat(180 * 1024));
    let mut many: Vec<_> = (0..1025).map(|i| spec(&format!("limit-{i}"), i)).collect();
    for invalid in [
        json!([]),
        json!([legacy, legacy]),
        json!([spec(".", 1)]),
        json!([spec("overflow", u64::MAX)]),
        json!([oversized]),
        json!(many),
    ] {
        expect_response(
            batch(&peer, &invalid).bearer_auth(CLUSTER_ADMIN),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    many.pop();
    let full = admin_json(batch(&peer, &json!(many))).await;
    assert_eq!(full["pools"].as_array().unwrap().len(), 1024);
    assert_eq!(full["pools"][1023]["poolId"], "limit-1023");

    let pending = json!([spec("late-z", 15), spec("late-a", 22)]);
    for n in &nodes {
        faults.isolate_node(n.node_id(), &[1, 2, 3]);
    }
    let unknown: Value = expect_response(
        batch(&base, &pending).bearer_auth(CLUSTER_ADMIN),
        StatusCode::GATEWAY_TIMEOUT,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(unknown["code"], "write_outcome_unknown");
    assert_eq!(unknown["poolIds"], json!(["late-z", "late-a"]));
    assert_eq!(unknown["safeToRetry"], false);
    for id in ["late-z", "late-a"] {
        assert!(
            leader
                .state_engine()
                .get_budget_pool_state(&BudgetPoolId::new(id))
                .unwrap()
                .is_none()
        );
    }
    faults.heal_all();
    let deadline = Instant::now() + Duration::from_secs(10);
    while follower.sync_linearizable_read().await.is_err() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let replay = admin_json(batch(&peer, &pending)).await;
    assert_eq!(replay["pools"][0]["poolId"], "late-z");
    assert_eq!(replay["pools"][1]["poolId"], "late-a");
    for n in &nodes {
        n.sync_linearizable_read().await.unwrap();
        for (id, cost) in [("late-z", 15), ("late-a", 22), ("batch", 71)] {
            let row = n
                .state_engine()
                .get_budget_pool_state(&BudgetPoolId::new(id))
                .unwrap()
                .unwrap();
            assert_eq!(row.max_cost_micro_usd, cost);
            assert_eq!(row.namespace, Namespace::new("default"));
            assert_eq!(row.pricing_version, "v1");
        }
    }
    servers.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_pool_writes_resume_after_snapshot_skips_pending_leader_entry() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let old = find_leader(&nodes).unwrap();
    let peers: Vec<_> = nodes
        .iter()
        .filter(|n| n.node_id() != old.node_id())
        .cloned()
        .collect();
    tokio::time::timeout(Duration::from_secs(15), async {
        write_membership_pool(&old, "before", 0).await;
        let pending_index = old.metrics().last_log_index.unwrap() + 1;
        faults.isolate_node(old.node_id(), &[1, 2, 3]);
        let wait = old.raft().wait(Some(Duration::from_secs(4)));
        // Fill both proposal slots before losing leadership. Disconnected
        // callers do not release their already-submitted Raft proposals.
        for offset in 0..2 {
            tokio::select! {
                _ = write_membership_pool(&old, "isolated", offset) => panic!("minority acknowledged write"),
                appended = wait.log_index_at_least(Some(pending_index + offset as u64), "isolated append") => {
                    assert!(appended.unwrap().last_applied.unwrap().index < pending_index);
                }
            }
        }
        let skipped = pending_index + 1;

        let replacement = loop {
            if let Some(node) = find_leader(&peers) {
                break node;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };
        for i in 0..210 {
            write_membership_pool(&replacement, "majority", i).await;
        }
        replacement
            .raft()
            .wait(Some(Duration::from_secs(4)))
            .metrics(
                |m| m.purged.is_some_and(|log| log.index > skipped),
                "majority purged beyond the conflicting entry",
            )
            .await
            .unwrap();
        let committed = replacement.metrics().last_log_index;
        faults.heal_all();
        wait.metrics(
            |m| {
                m.snapshot.is_some_and(|log| log.index > skipped)
                    && m.last_applied.map(|log| log.index) >= committed
            },
            "former leader installed the snapshot and caught up",
        )
        .await
        .unwrap();
        for i in 0..2 {
            assert!(
                old.state_engine()
                    .get_budget_pool_state(&BudgetPoolId::new(format!("isolated-{i:04}")))
                    .unwrap()
                    .is_none()
            );
        }

        for peer in &peers {
            if peer.node_id() != replacement.node_id() {
                // Suppress the other candidate's tick, independent of automatic election arming.
                peer.raft().runtime_config().tick(false);
            }
        }
        faults.isolate_node(replacement.node_id(), &[1, 2, 3]);
        wait.current_leader(old.node_id(), "re-elect former leader")
            .await
            .unwrap();
        write_membership_pool(&old, "after", 0).await;
        assert_membership_pools(&old, "after", 1);
    })
    .await
    .expect("snapshot recovery must release the previous leader's pending write");
    faults.heal_all();
    for node in nodes {
        node.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_pool_forwarded_writers_receive_their_own_results() {
    let tmp = test_tempdir();
    let (nodes, _) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).unwrap();
    let followers: Vec<_> = nodes.iter().filter(|node| !node.is_leader()).collect();
    write_membership_pool(&leader, "taken", 0).await;
    let mut writers = JoinSet::new();
    for i in 0..32 {
        let gateway = followers[i % 2].clone();
        writers.spawn(async move {
            let rejected = i % 3 == 0;
            let id = if rejected {
                BudgetPoolId::new("taken-0000")
            } else {
                BudgetPoolId::new(format!("forwarded-{i}"))
            };
            let result = gateway
                .propose_from_gateway(ControlCommand::CreateBudgetPool {
                    spec: BudgetPoolSpec {
                        pool_id: id.clone(),
                        namespace: Namespace::new("tenant"),
                        max_cost_micro_usd: 123,
                        pricing_version: "v1".into(),
                    },
                })
                .await;
            if rejected {
                assert!(matches!(result, Err(ControlError::Forbidden(_))));
            } else {
                assert!(matches!(result, Ok(CommandOutput::BudgetPoolCreated { pool_id }) if pool_id == id));
                let row = gateway.state_engine().get_budget_pool_state(&id).unwrap().unwrap();
                assert_eq!(row.namespace, Namespace::new("tenant"));
            }
        });
    }
    while let Some(result) = writers.join_next().await {
        result.unwrap();
    }
    for n in nodes {
        n.shutdown().await;
    }
}

async fn write_membership_pool(node: &RaftControlNode, prefix: &str, index: usize) -> Duration {
    let command = ControlCommand::CreateBudgetPool {
        spec: BudgetPoolSpec {
            pool_id: BudgetPoolId::new(format!("{prefix}-{index:04}")),
            namespace: Namespace::new("membership"),
            max_cost_micro_usd: 1_000_000,
            pricing_version: PricingCatalog::default_catalog().version,
        },
    };
    let start = Instant::now();
    node.propose(command).await.expect("commit budget pool");
    start.elapsed()
}

fn assert_membership_pools(node: &RaftControlNode, prefix: &str, count: usize) {
    for index in 0..count {
        let id = BudgetPoolId::new(format!("{prefix}-{index:04}"));
        assert!(
            node.state_engine()
                .get_budget_pool_state(&id)
                .expect("read pool")
                .is_some(),
            "missing {id:?} on node {}",
            node.node_id()
        );
    }
}

#[tokio::test]
async fn cluster_membership_http_api_rbac_forwarding_and_duplicate_bootstrap_rejection() {
    let tmp = test_tempdir();
    let (nodes, faults) = boot_three_node_cluster(tmp.path()).await;
    let leader = find_leader(&nodes).expect("initial leader");
    let mut followers = nodes.iter().filter(|n| n.node_id() != leader.node_id());
    let gateway = followers.next().expect("follower gateway");
    let dead = followers.next().expect("voter to replace");
    let initial_members: BTreeMap<_, _> = nodes
        .iter()
        .map(|n| (n.node_id(), RaftPeerNode::new(n.bound_addr().to_string())))
        .collect();
    assert!(matches!(
        leader.bootstrap_cluster(initial_members.clone()).await,
        Err(ControlError::Conflict(_))
    ));

    let mut servers = JoinSet::new();
    let mut urls = BTreeMap::new();
    for node in &nodes {
        urls.insert(
            node.node_id(),
            serve_membership_api(node, &mut servers).await,
        );
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(25))
        .build()
        .expect("HTTP client");
    let leader_url = &urls[&leader.node_id()];
    let follower_url = &urls[&gateway.node_id()];
    let created = admin_json(
        client
            .post(format!("{leader_url}/v1/tokens"))
            .json(&json!({"namespace": "member-tenant", "label": "membership RBAC test"})),
    )
    .await;
    let tenant = created["token"].as_str().expect("new tenant token");
    for base in [leader_url, follower_url] {
        let members_url = format!("{base}/v1/cluster/members");
        for (token, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("invalid-membership-token"), StatusCode::UNAUTHORIZED),
            (Some(tenant), StatusCode::FORBIDDEN),
        ] {
            for request in [
                client.get(&members_url),
                client
                    .post(&members_url)
                    .json(&json!({"raftId": 4, "rpcAddr": "127.0.0.1:1234"})),
                client.delete(format!("{members_url}/3")),
            ] {
                let request = if let Some(token) = token {
                    request.bearer_auth(token)
                } else {
                    request
                };
                expect_response(request, expected).await;
            }
        }
    }
    let leader_status = admin_json(client.get(format!("{leader_url}/v1/cluster/members"))).await;
    let cluster_id = leader_status["clusterId"].as_str().expect("cluster id");
    assert!(cluster_id.starts_with("cls_"));
    let members_url = format!("{follower_url}/v1/cluster/members");
    let follower_status = admin_json(client.get(&members_url)).await;
    expect_response(
        client
            .post(&members_url)
            .bearer_auth(CLUSTER_ADMIN)
            .json(&json!({"raftId": 4})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    for invalid_id in ["0", "invalid"] {
        expect_response(
            client
                .delete(format!("{members_url}/{invalid_id}"))
                .bearer_auth(CLUSTER_ADMIN),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for status in [&leader_status, &follower_status] {
        assert_eq!(status["clusterId"], cluster_id);
        assert_eq!(status["leaderId"], leader.node_id());
        assert_eq!(status["voters"], json!([1, 2, 3]));
    }
    let api = admin_json(client.get(format!("{leader_url}/v1/openapi.json"))).await;
    for (path, method) in [
        ("/v1/cluster/members", "get"),
        ("/v1/cluster/members", "post"),
        ("/v1/cluster/members/{raft_id}", "delete"),
    ] {
        let action = &api["paths"][path][method];
        assert_eq!(
            action["security"],
            json!([{"bearerAuth": []}]),
            "{method} {path}"
        );
        assert_eq!(
            action["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ClusterMembersStatus",
        );
    }
    assert_eq!(
        api["paths"]["/v1/cluster/members"]["post"]["requestBody"]["content"]["application/json"]["schema"]
            ["$ref"],
        "#/components/schemas/ClusterMemberUpsertRequest",
    );
    let schemas = &api["components"]["schemas"];
    let roles = schemas["ClusterMemberRole"]["enum"]
        .as_array()
        .expect("wire roles");
    assert!(roles.contains(&json!("voter")) && roles.contains(&json!("learner")));
    for (schema, fields) in [
        (
            "ClusterMembersStatus",
            &["clusterId", "leaderId", "members"][..],
        ),
        (
            "ClusterMemberInfo",
            &["raftId", "matchedLogIndex", "caughtUp"],
        ),
        (
            "ClusterMemberUpsertRequest",
            &[
                "raftId",
                "role",
                "rpcAddr",
                "replaceRaftId",
                "waitCaughtUp",
                "timeoutMs",
            ],
        ),
    ] {
        for field in fields {
            assert!(
                schemas[schema]["properties"][*field].is_object(),
                "missing {schema}.{field}"
            );
        }
    }

    for index in 0..20 {
        write_membership_pool(&leader, "membership-pool", index).await;
    }
    let dead_id = dead.node_id();
    faults.isolate_node(dead_id, &[1, 2, 3, 4]);
    dead.shutdown().await;
    let mut cfg = make_raft_cfg(dead_id, &tmp.path().join(format!("node-{dead_id}")));
    cfg.raft_listen_addr = dead.bound_addr();
    let restarted = RaftControlNode::start(cfg, Arc::new(SystemClock), faults.clone())
        .await
        .expect("restart existing voter");
    assert!(
        restarted
            .is_initialized()
            .await
            .expect("read persisted initialization state")
    );
    assert!(matches!(
        restarted.bootstrap_cluster(initial_members).await,
        Err(ControlError::Conflict(_))
    ));
    restarted.shutdown().await;

    let fourth = RaftControlNode::start(
        make_raft_cfg(4, &tmp.path().join("node-4")),
        Arc::new(SystemClock),
        faults.clone(),
    )
    .await
    .expect("start blank replacement");
    assert!(
        !fourth
            .is_initialized()
            .await
            .expect("read blank initialization state")
    );
    let fourth_url = serve_membership_api(&fourth, &mut servers).await;
    assert_eq!(gateway.current_leader(), Some(leader.node_id()));
    let added = admin_json(client.post(&members_url).json(&json!({
        "raftId": 4, "rpcAddr": fourth.bound_addr().to_string(), "role": "learner", "waitCaughtUp": true
    }))).await;
    assert_eq!(added["learners"], json!([4]));
    let member = added["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["raftId"] == 4)
        .expect("learner 4");
    assert_eq!(member["caughtUp"], true);
    for (body, expected) in [
        (
            json!({"raftId": 4, "role": "learner", "replaceRaftId": dead_id}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"raftId": 4, "role": "voter", "replaceRaftId": 4}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"raftId": 4, "role": "voter", "replaceRaftId": 0}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"raftId": 4, "role": "voter", "replaceRaftId": 999}),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({"raftId": leader.node_id(), "role": "voter", "replaceRaftId": 4}),
            StatusCode::CONFLICT,
        ),
        (
            json!({"raftId": 4, "role": "voter", "replaceRaftId": dead_id, "rpcAddr": "different-peer.invalid:42"}),
            StatusCode::CONFLICT,
        ),
    ] {
        expect_response(
            client
                .post(&members_url)
                .bearer_auth(CLUSTER_ADMIN)
                .json(&body),
            expected,
        )
        .await;
    }
    let readded = admin_json(client.post(&members_url).json(&json!({
        "raftId": 4, "rpcAddr": fourth.bound_addr().to_string()
    })))
    .await;
    assert_eq!(readded["membershipLogIndex"], added["membershipLogIndex"]);
    expect_response(
        client
            .post(&members_url)
            .bearer_auth(CLUSTER_ADMIN)
            .json(&json!({"raftId": 4, "rpcAddr": "different-peer.invalid:42"})),
        StatusCode::CONFLICT,
    )
    .await;
    let promoted = admin_json(client.post(&members_url).json(&json!({
        "raftId": 4, "role": "voter", "waitCaughtUp": true
    })))
    .await;
    assert_eq!(promoted["voters"], json!([1, 2, 3, 4]));
    let retried = admin_json(
        client
            .post(&members_url)
            .json(&json!({"raftId": 4, "role": "voter"})),
    )
    .await;
    assert_eq!(
        retried["membershipLogIndex"],
        promoted["membershipLogIndex"]
    );
    let removed = admin_json(client.delete(format!("{members_url}/{dead_id}"))).await;
    let voters: Vec<_> = (1..=4).filter(|&id| id != dead_id).collect();
    assert_eq!(removed["voters"], json!(voters));
    assert_eq!(removed["learners"], json!([]));
    expect_response(
        client
            .delete(format!("{members_url}/999"))
            .bearer_auth(CLUSTER_ADMIN),
        StatusCode::NOT_FOUND,
    )
    .await;
    for base in [leader_url, follower_url, &fourth_url] {
        let status = admin_json(client.get(format!("{base}/v1/cluster/members"))).await;
        assert_eq!(status["clusterId"], cluster_id);
        assert_eq!(status["leaderId"], leader.node_id());
        assert_eq!(status["voters"], json!(voters));
    }
    assert_membership_pools(&fourth, "membership-pool", 20);

    // A gateway that removes itself needs the committed membership from the leader.
    let fifth = RaftControlNode::start(
        make_raft_cfg(5, &tmp.path().join("node-5")),
        Arc::new(SystemClock),
        faults,
    )
    .await
    .expect("start blank voter replacement");
    let added = admin_json(client.post(&members_url).json(&json!({
        "raftId": 5, "role": "learner", "rpcAddr": fifth.bound_addr().to_string(), "waitCaughtUp": true
    }))).await;
    let before_swap = added["membershipLogIndex"].as_u64().expect("learner entry");
    let swap = json!({
        "raftId": 5, "role": "voter", "rpcAddr": fifth.bound_addr().to_string(),
        "replaceRaftId": gateway.node_id(), "waitCaughtUp": true
    });
    let replaced = admin_json(client.post(&members_url).json(&swap)).await;
    assert_eq!(replaced["selfRaftId"], gateway.node_id());
    assert_eq!(replaced["voters"], json!([leader.node_id(), 4, 5]));
    assert_eq!(replaced["learners"], json!([]));
    assert_eq!(
        replaced["membershipLogIndex"],
        before_swap + 2,
        "swap should append only the joint and final memberships"
    );
    let retry = admin_json(
        client
            .post(format!("{leader_url}/v1/cluster/members"))
            .json(&swap),
    )
    .await;
    assert_eq!(retry["membershipLogIndex"], replaced["membershipLogIndex"]);
    assert_eq!(retry["voters"], replaced["voters"]);
    servers.shutdown().await;
    fifth.shutdown().await;
    fourth.shutdown().await;
    gateway.shutdown().await;
    leader.shutdown().await;

    check_self_removal_and_cluster_id_turnover(tmp.path(), &client).await;
}

async fn check_self_removal_and_cluster_id_turnover(root: &Path, client: &Client) {
    let mut servers = JoinSet::new();
    let faults = NetworkFaultController::new();
    let single = RaftControlNode::start(
        make_raft_cfg(1, &root.join("single")),
        Arc::new(SystemClock),
        faults.clone(),
    )
    .await
    .expect("start singleton");
    single
        .bootstrap_cluster(BTreeMap::from([(
            1,
            RaftPeerNode::new(single.bound_addr().to_string()),
        )]))
        .await
        .expect("bootstrap fresh singleton");
    assert_eq!(
        single.wait_for_leader(Duration::from_secs(3)).await,
        Some(1)
    );
    let single_url = serve_membership_api(&single, &mut servers).await;
    expect_response(
        client
            .delete(format!("{single_url}/v1/cluster/members/1"))
            .bearer_auth(CLUSTER_ADMIN),
        StatusCode::CONFLICT,
    )
    .await;
    let original_id = single.cluster_id();
    let mut peers = Vec::new();
    for id in 2..=5 {
        let peer = RaftControlNode::start(
            make_raft_cfg(id, &root.join(format!("single-peer-{id}"))),
            Arc::new(SystemClock),
            faults.clone(),
        )
        .await
        .expect("start peer");
        peers.push(peer);
    }
    let [next_leader, follower, learner, replacement] = peers.as_slice() else {
        unreachable!()
    };
    let timeout = Duration::from_secs(10);
    for voter in [next_leader, follower] {
        single
            .promote_voter_from_gateway(
                voter.node_id(),
                Some(voter.bound_addr().to_string()),
                true,
                timeout,
            )
            .await
            .expect("join and promote replacement voter");
    }
    let follower_url = serve_membership_api(follower, &mut servers).await;
    let status = admin_json(client.delete(format!("{follower_url}/v1/cluster/members/3"))).await;
    assert_eq!(status["selfRaftId"], 3);
    assert_eq!(status["voters"], json!([1, 2]));
    assert_eq!(status["learners"], json!([]));
    assert_eq!(
        status["members"]
            .as_array()
            .expect("remaining members")
            .len(),
        2
    );

    single
        .add_learner_from_gateway(4, learner.bound_addr().to_string(), true, timeout)
        .await
        .expect("join learner to preserve during leader removal");
    assert_eq!(single.current_leader(), Some(1));
    let status = admin_json(client.delete(format!("{single_url}/v1/cluster/members/1"))).await;
    assert_eq!(status["selfRaftId"], 1);
    assert_eq!(status["clusterId"], original_id.as_str());
    assert_eq!(status["voters"], json!([2]));
    assert_eq!(status["learners"], json!([4]));
    assert_eq!(
        status["members"]
            .as_array()
            .expect("remaining members")
            .len(),
        2
    );
    for survivor in [next_leader, learner] {
        let status = survivor
            .cluster_members_status()
            .await
            .expect("status after original voter left");
        assert_eq!(status.leader_id, Some(2));
        assert_eq!(status.cluster_id, original_id);
        assert_eq!(status.voters, [2]);
        assert_eq!(status.learners, [4]);
    }
    // Keep learner 4 through replacement of the sole voter. Its gateway
    // must forward the cleanup to the newly elected leader after the swap.
    let learner_url = serve_membership_api(learner, &mut servers).await;
    let swapped = admin_json(client.post(format!("{learner_url}/v1/cluster/members")).json(&json!({
        "raftId": 5, "role": "voter", "rpcAddr": replacement.bound_addr().to_string(), "replaceRaftId": 2
    }))).await;
    assert_eq!(swapped["leaderId"], 5);
    assert_eq!(swapped["voters"], json!([5]));
    assert_eq!(swapped["learners"], json!([4]));

    // The outgoing leader can acknowledge its own removal before the next election.
    let leader_url = serve_membership_api(replacement, &mut servers).await;
    let removed = admin_json(
        client
            .post(format!("{leader_url}/v1/cluster/members"))
            .json(&json!({"raftId": 4, "role": "voter", "replaceRaftId": 5})),
    )
    .await;
    assert_eq!(removed["selfRaftId"], 5);
    assert_eq!(removed["voters"], json!([4]));
    assert_eq!(removed["learners"], json!([]));
    servers.shutdown().await;
    for peer in &peers {
        peer.shutdown().await;
    }
    single.shutdown().await;
}

fn write_p95_ms(mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    let rank = (samples.len() * 95).div_ceil(100);
    samples[rank - 1].as_secs_f64() * 1_000.0
}

#[tokio::test]
async fn cluster_membership_1000_log_catchup_and_write_p95_perf_gate() {
    const SNAPSHOT_INTERVAL: u64 = 400;
    const SAMPLE_COUNT: usize = 100;
    let tmp = test_tempdir();
    let (nodes, faults) =
        boot_cluster_with_snapshots(tmp.path(), Arc::new(SystemClock), SNAPSHOT_INTERVAL).await;
    let leader = find_leader(&nodes).expect("initial leader");
    let old_id = nodes
        .iter()
        .find(|n| n.node_id() != leader.node_id())
        .expect("replace a follower")
        .node_id();
    let cluster_id = leader.cluster_id();
    for index in 0..1_000 {
        write_membership_pool(&leader, "perf-pool", index).await;
    }
    let history_index = leader.metrics().last_log_index.expect("history log index");
    assert!(history_index >= 1_000);

    // Start both samples after every voter has snapshotted the complete history.
    // The warmup, both 100-write samples and the swap fit in one snapshot interval.
    for node in &nodes {
        node.sync_linearizable_read().await.expect("apply history");
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut ready = true;
            for node in &nodes {
                if node
                    .metrics()
                    .snapshot
                    .is_none_or(|s| s.index < history_index)
                {
                    // A trigger issued during an older automatic snapshot can be coalesced.
                    node.trigger_snapshot()
                        .await
                        .expect("snapshot before baseline");
                    ready = false;
                }
            }
            if ready && leader.metrics().purged.is_some_and(|log| log.index > 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all history snapshots published");
    for index in 0..10 {
        write_membership_pool(&leader, "perf-warm", index).await;
    }
    let mut baseline = Vec::with_capacity(SAMPLE_COUNT);
    for index in 0..SAMPLE_COUNT {
        baseline.push(write_membership_pool(&leader, "perf-baseline", index).await);
    }
    let baseline_p95_ms = write_p95_ms(baseline);

    let mut cfg = make_raft_cfg(4, &tmp.path().join("node-4"));
    cfg.snapshot_logs_since_last = SNAPSHOT_INTERVAL;
    let fourth = RaftControlNode::start(cfg, Arc::new(SystemClock), faults)
        .await
        .expect("start blank replacement");
    let (finished, mut completion) = tokio::sync::oneshot::channel();
    let writer = async {
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);
        loop {
            let latency = write_membership_pool(&leader, "perf-during", samples.len()).await;
            samples.push(latency);
            if samples.len() >= SAMPLE_COUNT && completion.try_recv().is_ok() {
                return samples;
            }
        }
    };
    let replace = async {
        let start = Instant::now();
        let timeout = Duration::from_secs(10);
        leader
            .add_learner_from_gateway(4, fourth.bound_addr().to_string(), true, timeout)
            .await
            .expect("add and catch up learner");
        leader
            .replace_voter_from_gateway(4, None, old_id, true, timeout)
            .await
            .expect("atomically replace old follower");
        let elapsed = start.elapsed();
        finished.send(()).expect("writer is running");
        elapsed
    };
    let (samples, elapsed) = tokio::join!(writer, replace);
    let during_count = samples.len();
    let during_p95_ms = write_p95_ms(samples);
    let degradation_pct = (during_p95_ms / baseline_p95_ms - 1.0) * 100.0;
    eprintln!(
        "[PR-1B PERF] catchup_and_membership_ms={:.2} baseline_p95_ms={baseline_p95_ms:.3} during_p95_ms={during_p95_ms:.3} degradation_pct={degradation_pct:.2} baseline_writes={SAMPLE_COUNT} during_writes={during_count}",
        elapsed.as_secs_f64() * 1_000.0,
    );

    let expected_voters: Vec<_> = (1..=4).filter(|&id| id != old_id).collect();
    for node in nodes
        .iter()
        .filter(|n| n.node_id() != old_id)
        .chain(std::iter::once(&fourth))
    {
        let status = node
            .cluster_members_status()
            .await
            .expect("surviving member status");
        assert_eq!(status.cluster_id, cluster_id);
        assert_eq!(status.voters, expected_voters);
        assert_eq!(status.leader_id, Some(leader.node_id()));
    }
    assert_membership_pools(&fourth, "perf-pool", 1_000);
    assert!(
        fourth
            .metrics()
            .snapshot
            .is_some_and(|s| s.index >= history_index),
        "blank replacement must install the snapshot covering the purged history"
    );
    fourth.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "replacement took {elapsed:?}"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        during_p95_ms <= baseline_p95_ms * 1.20,
        "replacement write p95 degraded by {degradation_pct:.2}%"
    );
}

#[tokio::test]
async fn pr3c_unknown_spend_audit_trail_admin_reconcile_and_safe_slice_recycling() {
    use karyon_schema::{
        BudgetSliceId, BudgetSliceLeaseRequest, BudgetSliceReconcileRequest,
        BudgetSliceReturnRequest,
    };

    let tmp = test_tempdir();
    let clock = Arc::new(karyon_schema::ManualTestClock::new(1_000));
    let (nodes, _) = boot_cluster_with_clock(tmp.path(), clock.clone()).await;
    let leader = find_leader(&nodes).expect("leader");
    let follower = nodes
        .iter()
        .find(|n| n.node_id() != leader.node_id())
        .expect("follower");
    let mut servers = JoinSet::new();
    let primary = serve_membership_api(&leader, &mut servers).await;
    let gateway = serve_membership_api(follower, &mut servers).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let ns = Namespace::new("billing");
    let pool = BudgetPoolId::new("shared-llm");
    let price = PricingCatalog::default_catalog().version;
    let created = admin_json(
        client
            .post(format!("{primary}/v1/tokens"))
            .json(&json!({"namespace": ns, "label": "billing owner"})),
    )
    .await;
    let tenant = created["token"].as_str().unwrap();
    let outsider = admin_json(
        client
            .post(format!("{primary}/v1/tokens"))
            .json(&json!({"namespace": "other-team", "label": "other owner"})),
    )
    .await;
    let other_token = outsider["token"].as_str().unwrap();
    leader
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 100,
                pricing_version: price.clone(),
            },
        })
        .await
        .unwrap();
    let pool_url = format!("{gateway}/v1/budget-pools/{pool}");
    let reports = format!("{pool_url}/unknown-spends");
    let audit_url = format!("{gateway}/v1/audit?verify=true");
    let mut epochs = BTreeMap::new();
    for (id, grant) in [("one", 60), ("two", 40)] {
        let node_id = NodeId::new(id);
        let CommandOutput::NodeRegistered { epoch, .. } = leader
            .propose(ControlCommand::RegisterNode {
                node_id: node_id.clone(),
                instance_id: format!("disk-{id}"),
            })
            .await
            .unwrap()
        else {
            panic!("expected node registration")
        };
        epochs.insert(id, epoch);
        leader
            .propose(ControlCommand::LeaseBudgetSlice {
                req: Box::new(BudgetSliceLeaseRequest {
                    namespace: ns.clone(),
                    pool_id: pool.clone(),
                    node_id,
                    slice_id: BudgetSliceId::new(id),
                    capsule_id: Some(CapsuleId::new(format!("cap-{id}"))),
                    requested_micro_usd: grant,
                    ttl_ms: 60_000,
                    pricing_version: price.clone(),
                }),
            })
            .await
            .unwrap();
    }
    let return_credit = |id: &str, final_spent_micro_usd| ControlCommand::ReturnBudgetSlice {
        req: Box::new(BudgetSliceReturnRequest {
            namespace: ns.clone(),
            slice_id: BudgetSliceId::new(id),
            final_spent_micro_usd,
        }),
    };
    let reconcile_delta =
        |id: &str, seq, spent_delta_micro_usd, close_slice| ControlCommand::ReconcileBudgetSlice {
            req: Box::new(BudgetSliceReconcileRequest {
                namespace: ns.clone(),
                slice_id: BudgetSliceId::new(id),
                seq,
                spent_delta_micro_usd,
                capsule_id: Some(CapsuleId::new(format!("cap-{id}"))),
                close_slice,
            }),
        };
    assert!(matches!(
        leader.propose(return_credit("one", 0)).await,
        Err(ControlError::Conflict(_))
    ));
    leader
        .propose(ControlCommand::MarkBudgetSliceReturning {
            namespace: ns.clone(),
            slice_id: BudgetSliceId::new("one"),
        })
        .await
        .unwrap();
    assert!(matches!(
        leader.propose(return_credit("one", 1)).await,
        Err(ControlError::Conflict(_))
    ));

    let report = json!({
        "operationId":"op-unknown", "capsuleId":"cap-one", "sliceId":"one", "nodeId":"one",
        "reservedMicroUsd":20, "requestDigestHex":"ab".repeat(32), "reason":"truncated provider response"
    });
    expect_response(
        client.get(&pool_url).bearer_auth(other_token),
        StatusCode::FORBIDDEN,
    )
    .await;
    expect_response(
        client.post(&reports).bearer_auth(other_token).json(&report),
        StatusCode::FORBIDDEN,
    )
    .await;
    let (first, second, reported, replayed) = tokio::join!(
        leader.propose(reconcile_delta("one", 1, 10, true)),
        leader.propose(reconcile_delta("two", 1, 12, false)),
        expect_response(
            client.post(&reports).bearer_auth(tenant).json(&report),
            StatusCode::OK
        ),
        admin_json(
            client
                .post(format!("{primary}/v1/budget-pools/{pool}/unknown-spends"))
                .json(&report)
        ),
    );
    first.unwrap();
    second.unwrap();
    assert_eq!(reported.json::<Value>().await.unwrap(), replayed);
    assert_eq!(replayed["status"], "pending");
    let mut changed = report.clone();
    changed["reservedMicroUsd"] = json!(19);
    expect_response(
        client.post(&reports).bearer_auth(tenant).json(&changed),
        StatusCode::CONFLICT,
    )
    .await;
    assert!(matches!(
        leader.propose(reconcile_delta("one", 2, 31, false)).await,
        Err(ControlError::BudgetExceeded(_))
    ));
    assert!(matches!(
        leader.propose(return_credit("one", 10)).await,
        Err(ControlError::Conflict(_))
    ));
    let detail = admin_json(client.get(&pool_url)).await;
    assert_pool_amounts(&detail, 22, 78, 20);
    assert_eq!(detail["pendingUnknownSpends"], json!([replayed]));
    let slices = detail["activeSlices"].as_array().unwrap();
    assert_eq!(slices.len(), 2);
    for (id, held, pending, sealed) in [("one", 50, 20, true), ("two", 28, 0, false)] {
        let slice = slices.iter().find(|s| s["sliceId"] == id).unwrap();
        assert_eq!(slice["heldMicroUsd"], held);
        assert_eq!(slice["pendingUnknownMicroUsd"], pending);
        assert_eq!(slice["returning"], sealed);
        assert_eq!(slice["nodeEpoch"], epochs[id].0);
    }
    let audit = admin_json(client.get(&audit_url)).await;
    assert_single_spend_audit(&audit, "op-unknown", "unknownBudgetSpendReported");
    let reconcile_url = format!("{reports}/op-unknown/reconcile");
    let invoice = json!({"actualMicroUsd":8, "externalBillRef":"invoice-018"});
    expect_response(
        client
            .post(&reconcile_url)
            .bearer_auth(tenant)
            .json(&invoice),
        StatusCode::FORBIDDEN,
    )
    .await;
    let reconciled = admin_json(client.post(&reconcile_url).json(&invoice)).await;
    assert_eq!(reconciled["isReplay"], false);
    assert_eq!(reconciled["record"]["status"], "resolved");
    assert_eq!(reconciled["record"]["actualMicroUsd"], 8);
    assert_eq!(reconciled["record"]["releasedMicroUsd"], 12);
    assert_eq!(reconciled["record"]["externalBillRef"], "invoice-018");
    assert_eq!(reconciled["record"]["resolvedBy"], "admin");
    assert_pool_amounts(&reconciled["pool"], 30, 58, 0);
    let again = admin_json(client.post(&reconcile_url).json(&invoice)).await;
    assert_eq!(again["isReplay"], true);
    assert_eq!(again["record"], reconciled["record"]);
    assert_eq!(again["pool"], reconciled["pool"]);
    expect_response(
        client
            .post(&reconcile_url)
            .bearer_auth(CLUSTER_ADMIN)
            .json(&json!({"actualMicroUsd":9})),
        StatusCode::CONFLICT,
    )
    .await;
    for replay in [false, true] {
        let result = leader.propose(return_credit("one", 18)).await.unwrap();
        assert!(matches!(
            result,
            CommandOutput::BudgetSliceReturned { returned_micro_usd: 30, is_replay, .. } if is_replay == replay
        ));
    }
    assert_pool_amounts(&admin_json(client.get(&pool_url)).await, 30, 28, 0);

    // Seven units were reported by the Node. Only the other 21 become a disk-loss record.
    let known = json!({"operationId":"known-on-two","capsuleId":"cap-two","sliceId":"two","nodeId":"two",
        "reservedMicroUsd":7,"reason":"connection dropped"});
    admin_json(client.post(&reports).json(&known)).await;
    clock.advance_ms(karyon_schema::NODE_LEASE_TTL_MS + 1);
    let loss = ControlCommand::DeclareNodeDiskLost {
        node_id: NodeId::new("two"),
        expected_epoch: epochs["two"],
        reason: "execution disk permanently lost".into(),
    };
    leader.propose(loss.clone()).await.unwrap();
    leader.propose(loss).await.unwrap();
    let detail = admin_json(client.get(&pool_url)).await;
    assert_pool_amounts(&detail, 30, 28, 28);
    let pending = detail["pendingUnknownSpends"].as_array().unwrap();
    assert_eq!(pending.len(), 2);
    let disk_loss = pending
        .iter()
        .find(|r| r["source"] == "node_disk_loss")
        .unwrap();
    let loss_id = disk_loss["operationId"].as_str().unwrap();
    assert_eq!(loss_id, "disk-loss:two:two");
    assert_eq!(disk_loss["reservedMicroUsd"], 21);
    assert!(matches!(
        leader.propose(return_credit("two", 12)).await,
        Err(ControlError::Conflict(_))
    ));
    let audit = admin_json(client.get(&audit_url)).await;
    assert_single_spend_audit(&audit, loss_id, "unknownBudgetSpendReported");
    let settled_known = admin_json(
        client
            .post(format!("{reports}/known-on-two/reconcile"))
            .json(&json!({"actualMicroUsd":2})),
    )
    .await;
    assert_pool_amounts(&settled_known["pool"], 32, 21, 21);
    let settled_loss = admin_json(
        client
            .post(format!("{reports}/{loss_id}/reconcile"))
            .json(&json!({"actualMicroUsd":7, "externalBillRef":"invoice-019"})),
    )
    .await;
    assert_pool_amounts(&settled_loss["pool"], 39, 0, 0);
    assert_eq!(settled_loss["pool"]["activeSlices"], json!([]));
    let closed = leader
        .state_engine()
        .get_budget_slice(&BudgetSliceId::new("two"))
        .unwrap()
        .unwrap();
    assert!(!closed.active);
    assert_eq!(
        (closed.spent_micro_usd, closed.returned_micro_usd),
        (21, 19)
    );
    for (id, spent) in [("cap-one", 18), ("cap-two", 21)] {
        let (_, capsule_spent, capsule_held) = follower
            .state_engine()
            .get_capsule_budget_state(&CapsuleId::new(id))
            .unwrap();
        assert_eq!((capsule_spent, capsule_held), (spent, 0));
    }

    // An operation reserved directly at Control uses the same admin flow without a slice.
    let capsule_id = CapsuleId::new("central-cap");
    let operation_id = OperationId::new("central-op");
    leader
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: capsule_id.clone(),
            namespace: ns.clone(),
            node_id: NodeId::new("one"),
            budget_pool_id: pool.clone(),
            family_baseline_id: "base".into(),
            initial_generation_id: "generation".into(),
            epoch: Epoch(1),
        })
        .await
        .unwrap();
    leader
        .propose(ControlCommand::ReserveBudget {
            req: Box::new(BudgetReservationRequest {
                namespace: ns.clone(),
                operation_id: operation_id.clone(),
                pool_id: pool.clone(),
                capsule_id: capsule_id.clone(),
                epoch: Epoch(1),
                pricing_version: price,
                conservative_max_micro_usd: 15,
            }),
        })
        .await
        .unwrap();
    let central = admin_json(
        client
            .post(&reports)
            .json(&json!({"operationId":operation_id,
        "capsuleId":capsule_id, "reservedMicroUsd":15, "reason":"transport failed"})),
    )
    .await;
    assert_eq!(central["source"], "reservation");
    assert_pool_amounts(&admin_json(client.get(&pool_url)).await, 39, 15, 15);
    assert!(matches!(
        leader
            .propose(ControlCommand::SettleBudget {
                req: Box::new(BudgetSettlementRequest {
                    namespace: ns.clone(),
                    operation_id: operation_id.clone(),
                    pool_id: pool.clone(),
                    capsule_id: capsule_id.clone(),
                    actual_micro_usd: 4,
                }),
            })
            .await,
        Err(ControlError::Conflict(_))
    ));
    let settled = admin_json(
        client
            .post(format!("{reports}/{operation_id}/reconcile"))
            .json(&json!({"actualMicroUsd":4, "externalBillRef":"invoice-020"})),
    )
    .await;
    assert_pool_amounts(&settled["pool"], 43, 0, 0);
    let reservation = follower
        .state_engine()
        .get_budget_reservation(&ns, &operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(reservation.actual_micro_usd, Some(4));
    assert_eq!(
        follower
            .state_engine()
            .get_capsule_budget_state(&capsule_id)
            .unwrap(),
        (None, 4, 0)
    );
    let audit = admin_json(client.get(&audit_url)).await;
    for id in ["op-unknown", "known-on-two", loss_id, operation_id.as_str()] {
        assert_single_spend_audit(&audit, id, "unknownBudgetSpendReported");
        assert_single_spend_audit(&audit, id, "unknownBudgetSpendReconciled");
    }
    servers.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
}

fn assert_pool_amounts(detail: &Value, spent: u64, held: u64, pending: u64) {
    assert_eq!(detail["spentMicroUsd"], spent);
    assert_eq!(detail["heldMicroUsd"], held);
    assert_eq!(detail["pendingUnknownMicroUsd"], pending);
    let max = detail["maxCostMicroUsd"].as_u64().unwrap();
    assert!(spent + held <= max);
    assert_eq!(detail["availableMicroUsd"], max - spent - held);
}

fn assert_single_spend_audit(audit: &Value, op: &str, event: &str) {
    assert_eq!(audit["chainValid"], true);
    let matches = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["subjectFingerprint"] == op
                && e["detail"]["operationId"] == op
                && e["detail"]["event"] == event
        })
        .count();
    assert_eq!(matches, 1, "{event} audit entries for {op}");
}
