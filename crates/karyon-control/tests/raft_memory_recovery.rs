//! A committed Raft prefix may outlive every in-memory copy and every pending SQLite write.
#![cfg(target_os = "linux")]

use karyon_control::raft::snapshot::SnapshotDiskStore;
use karyon_control::{
    CommandOutput, ControlCommand, NetworkFaultController, RaftControlConfig, RaftControlNode,
    RaftPeerNode, StateEngine,
};
use karyon_schema::{BudgetPoolId, BudgetPoolSpec, BudgetPoolState, Namespace, SystemClock};
use openraft::LogId;
use rusqlite::Connection;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout};

const WAIT: Duration = Duration::from_secs(12);
const GROUPS: u64 = 3;

async fn start(root: &Path, addresses: &[SocketAddr]) -> Vec<Arc<RaftControlNode>> {
    let mut nodes = Vec::new();
    let faults = NetworkFaultController::new();
    for (i, &address) in addresses.iter().enumerate() {
        let id = i as u64 + 1;
        let mut cfg = RaftControlConfig::single_node(root.join(id.to_string()), address);
        cfg.node_id = id;
        nodes.push(
            RaftControlNode::start(cfg, Arc::new(SystemClock), faults.clone())
                .await
                .unwrap(),
        );
    }
    nodes
}

async fn bootstrap(root: &Path, count: usize) -> Vec<Arc<RaftControlNode>> {
    let nodes = start(root, &vec!["127.0.0.1:0".parse().unwrap(); count]).await;
    let members = nodes
        .iter()
        .map(|n| (n.node_id(), RaftPeerNode::new(n.bound_addr().to_string())))
        .collect();
    nodes[0].bootstrap_cluster(members).await.unwrap();
    for node in &nodes {
        node.wait_for_leader(WAIT).await.unwrap();
        node.sync_linearizable_read().await.unwrap();
    }
    nodes
}

fn pool(n: u64) -> BudgetPoolSpec {
    BudgetPoolSpec {
        pool_id: BudgetPoolId::new(format!("ack-{n}")),
        namespace: Namespace::new("recovery"),
        max_cost_micro_usd: n + 100,
        pricing_version: "v1".into(),
    }
}

fn expected(spec: BudgetPoolSpec) -> BudgetPoolState {
    BudgetPoolState {
        pool_id: spec.pool_id,
        namespace: spec.namespace,
        max_cost_micro_usd: spec.max_cost_micro_usd,
        pricing_version: spec.pricing_version,
        spent_micro_usd: 0,
        held_micro_usd: 0,
    }
}

fn verify(engine: &StateEngine) {
    for i in 0..2 * GROUPS {
        let state = engine.get_budget_pool_state(&pool(i).pool_id).unwrap();
        assert_eq!(state, Some(expected(pool(i))));
    }
    // A replayed create can return the same pool, yet increment the sequence twice.
    assert_eq!(
        engine.get_raft_meta("projection_seq").unwrap(),
        Some(GROUPS.to_string())
    );
}

fn block_projection(node: &RaftControlNode) -> Connection {
    let db = Connection::open(&node.state_engine().durability_info().db_path).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(disk_position(&db).index > 0);
    db
}

fn disk_position(db: &Connection) -> LogId<u64> {
    let json: String = db
        .query_row(
            "SELECT meta_value FROM raft_meta WHERE meta_key='last_applied'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&json).unwrap()
}

async fn write_while_blocked(leader: &RaftControlNode, db: &Connection) -> LogId<u64> {
    let before = disk_position(db);
    // HTTP single-pool creates enter Raft through the grouped command. Separate proposals
    // ensure that a stalled writer cannot block the next memory apply on its SQLite mutex.
    let applied = timeout(Duration::from_secs(2), async {
        for i in 0..GROUPS {
            let pools = vec![pool(2 * i), pool(2 * i + 1)];
            let command = ControlCommand::CreateBudgetPools {
                pools: pools.clone(),
            };
            let CommandOutput::BudgetPoolsCreated { pools: receipts } =
                leader.propose(command).await.unwrap()
            else {
                panic!("missing pool receipts");
            };
            assert_eq!(
                receipts,
                pools.into_iter().map(expected).collect::<Vec<_>>()
            );
        }
        leader
            .raft()
            .wait(Some(WAIT))
            .applied_index_at_least(
                Some(before.index + GROUPS),
                "all acknowledged proposals applied",
            )
            .await
            .unwrap()
            .last_applied
            .unwrap()
    })
    .await
    .expect("Raft commit waited for the blocked SQLite projection");
    assert_eq!(disk_position(db), before);
    applied
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_projection_preserves_strong_reads_and_snapshot_contents() {
    let tmp = tempfile::tempdir().unwrap();
    let node = bootstrap(tmp.path(), 1).await.pop().unwrap();
    let db = block_projection(&node);
    let applied = write_while_blocked(&node, &db).await;
    node.trigger_snapshot().await.unwrap();

    // A reader may serve the in-memory version or wait for projection. It may never return
    // the previous version. Keep the writer blocked while the read enters the barrier.
    let reader = node.clone();
    let mut read = tokio::spawn(async move {
        reader.sync_linearizable_read().await.unwrap();
        tokio::task::spawn_blocking(move || verify(reader.state_engine()))
            .await
            .unwrap();
    });
    let early = timeout(Duration::from_millis(100), &mut read).await;
    db.execute_batch("ROLLBACK").unwrap();
    match early {
        Ok(done) => done.unwrap(),
        Err(_) => timeout(WAIT, read).await.unwrap().unwrap(),
    }
    node.raft()
        .wait(Some(WAIT))
        .metrics(
            |m| m.snapshot == Some(applied),
            "snapshot includes the acknowledged prefix",
        )
        .await
        .unwrap();
    let (meta, image) = SnapshotDiskStore::open(&tmp.path().join("1/raft-node-1/snapshots"))
        .unwrap()
        .load_current()
        .unwrap()
        .unwrap();
    assert_eq!(meta.last_log_id, Some(applied));
    let restored =
        StateEngine::open(&tmp.path().join("restored.sqlite"), Arc::new(SystemClock)).unwrap();
    restored.install_zstd_snapshot(&image).unwrap();
    verify(&restored);
    assert_eq!(
        serde_json::from_str::<LogId<u64>>(
            &restored.get_raft_meta("last_applied").unwrap().unwrap()
        )
        .unwrap(),
        applied
    );
    node.shutdown().await;
}

#[tokio::test]
async fn killed_voters_recover_unprojected_acknowledgements_after_election() {
    const CHILD: &str = "KARYON_TEST_KILL_UNPROJECTED_VOTERS";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = Path::new(&root);
        let nodes = bootstrap(root, 3).await;
        let locks = nodes
            .iter()
            .map(|n| block_projection(n))
            .collect::<Vec<_>>();
        let i = nodes.iter().position(|n| n.is_leader()).unwrap();
        let leader = &nodes[i];
        let applied = write_while_blocked(leader, &locks[i]).await;
        for db in &locks {
            assert!(disk_position(db).index < applied.index);
        }
        let addresses = nodes.iter().map(|n| n.bound_addr()).collect::<Vec<_>>();
        let proof = (addresses, leader.cluster_id(), applied);
        fs::write(root.join("tmp"), serde_json::to_vec(&proof).unwrap()).unwrap();
        fs::rename(root.join("tmp"), root.join("acked")).unwrap();
        sleep(Duration::from_secs(30)).await;
        panic!("parent did not kill the cluster");
    }

    let tmp = tempfile::tempdir().unwrap();
    let proof = tmp.path().join("acked");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "killed_voters_recover_unprojected_acknowledgements_after_election",
            "--nocapture",
        ])
        .env(CHILD, tmp.path())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + WAIT * 2;
    while !proof.exists() && Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "cluster exited before acknowledging writes"
        );
        sleep(Duration::from_millis(10)).await;
    }
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    let (addresses, cluster, applied): (Vec<SocketAddr>, String, LogId<u64>) =
        serde_json::from_slice(&fs::read(proof).expect("no acknowledged prefix")).unwrap();
    let nodes = start(tmp.path(), &addresses).await;
    for node in &nodes {
        node.raft()
            .wait(Some(WAIT))
            .metrics(
                |m| m.current_term > applied.leader_id.term && m.current_leader.is_some(),
                "new election after losing all volatile copies",
            )
            .await
            .unwrap();
        assert_eq!(node.cluster_id(), cluster);
        node.sync_linearizable_read().await.unwrap();
        verify(node.state_engine());
    }
    for node in &nodes {
        node.shutdown().await;
    }
}
