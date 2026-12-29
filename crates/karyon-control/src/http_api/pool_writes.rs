use super::pool_trace::RequestTrace;
use crate::{CommandOutput, ControlCommand, ControlError, ControlService};
use futures::stream::{FuturesUnordered, StreamExt};
use karyon_schema::{BudgetPoolSpec, BudgetPoolState};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc, oneshot};
use tokio::time::{Duration, Instant};

const GROUP: usize = 256;
// Bound proposals independently of receipts waiting for the local replica.
// A disconnected gateway may retain at most eight groups, including transfers.
const IN_FLIGHT: usize = 4;
const EXTRA_RECEIPTS: usize = 4;
const SPEC_BYTES: usize = (180 * 1024 - 64) / GROUP - 1;

enum Outcome {
    Committed(BudgetPoolState),
    SubmitSeparately,
}

struct Reply {
    tx: oneshot::Sender<Result<Outcome, ControlError>>,
    trace: Option<RequestTrace>,
}

struct Pending {
    spec: BudgetPoolSpec,
    deadline: Instant,
    reply: Reply,
}

#[derive(Clone, Default)]
pub(super) struct PoolWrites(Arc<OnceLock<mpsc::Sender<Pending>>>);

impl PoolWrites {
    pub(super) async fn create(
        &self,
        service: &Arc<ControlService>,
        spec: BudgetPoolSpec,
        trace: Option<RequestTrace>,
    ) -> Result<BudgetPoolState, ControlError> {
        let deadline = Instant::now() + Duration::from_secs(4);
        let state = if service.raft().is_some() && serde_json::to_vec(&spec)?.len() <= SPEC_BYTES {
            let queue = self.0.get_or_init(|| {
                let (tx, rx) = mpsc::channel(1024);
                tokio::spawn(run(service.clone(), rx));
                tx
            });
            let (tx, wait) = oneshot::channel();
            if let Some(t) = &trace {
                t.queued();
            }
            queue
                .send(Pending {
                    spec: spec.clone(),
                    deadline,
                    reply: Reply {
                        tx,
                        trace: trace.clone(),
                    },
                })
                .await
                .map_err(|_| ControlError::Transport("pool writer closed".into()))?;
            wait.await
                .map_err(|_| ControlError::Transport("pool writer dropped receipt".into()))??
        } else {
            Outcome::SubmitSeparately
        };
        let pool = match state {
            Outcome::Committed(pool) => pool,
            Outcome::SubmitSeparately => {
                if Instant::now() >= deadline {
                    return Err(ControlError::RpcTimeout("pool write expired".into()));
                }
                let cmd = ControlCommand::CreateBudgetPool { spec: spec.clone() };
                let timing = RequestTrace::submit(trace.iter());
                if !matches!(
                    service
                        .propose_with_transfer(cmd, None, timing.as_deref())
                        .await?,
                    CommandOutput::BudgetPoolCreated { .. }
                ) {
                    return Err(ControlError::InvalidState("unexpected pool result".into()));
                }
                service
                    .engine()
                    .get_budget_pool_state(&spec.pool_id)?
                    .ok_or_else(|| ControlError::Transport("missing budget pool receipt".into()))?
            }
        };
        if pool.pool_id != spec.pool_id {
            return Err(ControlError::Transport(
                "mismatched budget pool receipt".into(),
            ));
        }
        crate::store::verify_pool_spec(&pool, &spec)?;
        Ok(pool)
    }
}

async fn run(service: Arc<ControlService>, mut rx: mpsc::Receiver<Pending>) {
    let mut pending = Vec::with_capacity(GROUP);
    let mut ids = HashSet::with_capacity(GROUP);
    // Poll queued groups while their predecessors wait for commit or local apply.
    // Poll ready receipts first so another full queue cannot delay delivery.
    let transfers = Semaphore::new(IN_FLIGHT);
    let mut proposals = FuturesUnordered::new();
    loop {
        let transfer = tokio::select! {
            biased;
            _ = proposals.next(), if !proposals.is_empty() => continue,
            next = async {
                // Acquire before draining so backpressure still builds full groups.
                let transfer = transfers.acquire().await.ok()?;
                (rx.recv_many(&mut pending, GROUP).await > 0).then_some(transfer)
            }, if proposals.len() < IN_FLIGHT + EXTRA_RECEIPTS => {
                let Some(transfer) = next else { break };
                transfer
            }
        };
        // Give ready HTTP tasks a chance to fill tiny groups.
        for _ in 0..4 {
            if pending.len() >= 4 {
                break;
            }
            tokio::task::yield_now().await;
            while pending.len() < GROUP {
                let Ok(item) = rx.try_recv() else { break };
                pending.push(item);
            }
        }
        ids.clear();
        let mut latest = Instant::now();
        let mut pools = Vec::with_capacity(pending.len());
        let mut replies = Vec::with_capacity(pending.len());
        for item in pending.drain(..) {
            if item.reply.tx.is_closed() {
                continue;
            }
            if Instant::now() >= item.deadline {
                let _ = item
                    .reply
                    .tx
                    .send(Err(ControlError::RpcTimeout("pool write expired".into())));
                continue;
            }
            if !ids.insert(item.spec.pool_id.clone()) {
                let _ = item.reply.tx.send(Ok(Outcome::SubmitSeparately));
                continue;
            }
            latest = latest.max(item.deadline);
            pools.push(item.spec);
            replies.push(item.reply);
        }
        if pools.is_empty() {
            continue;
        }
        proposals.push(submit(&service, latest, pools, replies, transfer));
    }
    while proposals.next().await.is_some() {}
}

async fn submit(
    service: &ControlService,
    latest: Instant,
    pools: Vec<BudgetPoolSpec>,
    replies: Vec<Reply>,
    transfer: SemaphorePermit<'_>,
) {
    let timing = RequestTrace::submit(replies.iter().filter_map(|r| r.trace.as_ref()));
    let proposal = service.propose_with_transfer(
        ControlCommand::CreateBudgetPools { pools },
        Some(transfer),
        timing.as_deref(),
    );
    let result = tokio::time::timeout_at(latest, proposal)
        .await
        .unwrap_or_else(|_| Err(ControlError::RpcTimeout("pool write expired".into())));
    let failure = match result {
        Ok(CommandOutput::BudgetPoolsCreated { pools }) if pools.len() == replies.len() => {
            for (Reply { tx, .. }, pool) in replies.into_iter().zip(pools) {
                let _ = tx.send(Ok(Outcome::Committed(pool)));
            }
            return;
        }
        Ok(_) => ControlError::Transport("invalid pool group receipt".into()),
        Err(ControlError::Conflict(_) | ControlError::Forbidden(_)) if replies.len() > 1 => {
            for Reply { tx, .. } in replies {
                let _ = tx.send(Ok(Outcome::SubmitSeparately));
            }
            return;
        }
        Err(err) => err,
    };
    for Reply { tx, .. } in replies {
        let _ = tx.send(Err(failure.clone()));
    }
}

#[cfg(test)]
async fn create_and_verify(writer: PoolWrites, service: Arc<ControlService>, n: u64) {
    use karyon_schema::{BudgetPoolId, Namespace, PricingCatalog};
    let spec = BudgetPoolSpec {
        pool_id: BudgetPoolId::new(format!("queued-{n}")),
        namespace: Namespace::new("isolated"),
        max_cost_micro_usd: 100,
        pricing_version: PricingCatalog::default_catalog().version,
    };
    let state = writer.create(&service, spec.clone(), None).await.unwrap();
    assert_eq!(state.pool_id, spec.pool_id);
    assert_eq!(
        service
            .engine()
            .get_budget_pool_state(&spec.pool_id)
            .unwrap(),
        Some(state)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_http_pool_groups_reach_raft_but_wait_for_quorum_before_replying() {
    use karyon_broker::CapsuleTokenSigner;

    let dir = tempfile::tempdir().unwrap();
    let nodes = crate::raft::group_commit::isolated_cluster(dir.path(), 1, 0).await;
    let leader = &nodes[0];
    let initial = leader.metrics().last_log_index.unwrap();
    let service = ControlService::new_with_raft(leader.clone(), CapsuleTokenSigner::generate());
    let writer = PoolWrites::default();
    let mut writes = tokio::task::JoinSet::new();
    for n in 1..=2 {
        writes.spawn(create_and_verify(writer.clone(), service.clone(), n));
        // Send the next request only after the previous one is in a separate log entry.
        leader
            .raft()
            .wait(Some(Duration::from_secs(1)))
            .metrics(
                |m| m.last_log_index == Some(initial + n),
                "prebatched pool command reached the log before quorum",
            )
            .await
            .unwrap();
    }
    assert_eq!(leader.metrics().last_applied.unwrap().index, initial);
    assert!(writes.try_join_next().is_none());
    leader.faults().heal_all();
    while let Some(write) = writes.join_next().await {
        write.unwrap();
    }
    for node in &nodes {
        node.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_pool_groups_commit_but_wait_for_local_apply_before_replying() {
    use karyon_broker::CapsuleTokenSigner;

    let dir = tempfile::tempdir().unwrap();
    let nodes = crate::raft::group_commit::isolated_cluster(dir.path(), 1, 0).await;
    let leader = &nodes[0];
    let gateway = &nodes[1];
    let faults = leader.faults();
    faults.heal_all();
    gateway
        .wait_for_leader(Duration::from_secs(2))
        .await
        .unwrap();
    gateway.sync_linearizable_read().await.unwrap();
    let initial = leader.metrics().last_applied.unwrap().index;
    // Permit forwarding to the leader and commits with the other voter. Only the
    // forwarding gateway's projection should stall.
    faults.block_link(leader.node_id(), gateway.node_id());
    let service = ControlService::new_with_raft(gateway.clone(), CapsuleTokenSigner::generate());
    let writer = PoolWrites::default();
    let mut writes = tokio::task::JoinSet::new();
    // Each group must be committed by a majority before we offer the next.
    // A stalled local replica must not hold all four transfer permits.
    for n in 1..=8 {
        writes.spawn(create_and_verify(writer.clone(), service.clone(), n));
        leader
            .raft()
            .wait(Some(Duration::from_secs(1)))
            .applied_index_at_least(Some(initial + n), "next forwarded group committed")
            .await
            .unwrap();
    }
    // Keep a hard bound on pending receipts even if the gateway never catches up.
    writes.spawn(create_and_verify(writer.clone(), service.clone(), 9));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(leader.metrics().last_applied.unwrap().index, initial + 8);
    assert_eq!(gateway.metrics().last_applied.unwrap().index, initial);
    assert!(writes.try_join_next().is_none());
    faults.heal_all();
    while let Some(write) = writes.join_next().await {
        write.unwrap();
    }
    for node in &nodes {
        node.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_pool_http_trace_matches_local_and_forwarded_commits() {
    use karyon_broker::CapsuleTokenSigner;
    use karyon_schema::{BudgetPoolId, Namespace, PricingCatalog};

    // A separate process owns the opt-in trace directory and both file writers.
    const CHILD: &str = "KARYON_TEST_REQUEST_TRACE";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(
                "http_api::pool_writes::single_pool_http_trace_matches_local_and_forwarded_commits",
            )
            .arg("--exact")
            .env(CHILD, "1")
            .env("KARYON_RAFT_TRACE_DIR", dir.path())
            .output()
            .unwrap();
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "{child:?}"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let nodes = crate::raft::group_commit::isolated_cluster(dir.path(), 1, 0).await;
    let leader = &nodes[0];
    leader.faults().heal_all();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut commits = Vec::new();
    let ids = ["0000000000000123", "abcdeffedcba0001"];
    for (node, id) in nodes.iter().zip(ids) {
        node.wait_for_leader(Duration::from_secs(2)).await.unwrap();
        node.sync_linearizable_read().await.unwrap();
        let service = ControlService::new_with_raft(node.clone(), CapsuleTokenSigner::generate());
        let router = super::build_http_router(service);
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/budget-pools", socket.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(socket, router).await.unwrap() });
        let spec = BudgetPoolSpec {
            pool_id: BudgetPoolId::new(format!("private-{}", node.node_id())),
            namespace: Namespace::new("default"),
            max_cost_micro_usd: 100,
            pricing_version: PricingCatalog::default_catalog().version,
        };
        let before = leader.metrics().last_log_index.unwrap();
        let post = |header| {
            http.post(&url)
                .header("x-karyon-trace-id", header)
                .json(&spec)
                .send()
        };
        let response = post(id).await.unwrap();
        assert_eq!(response.status(), 200);
        let pool: BudgetPoolState = response.json().await.unwrap();
        assert_eq!(pool.pool_id, spec.pool_id);
        let applied = node
            .state_engine()
            .raft_position()
            .unwrap()
            .last_applied
            .unwrap();
        commits.push((before, applied.index));
        assert_eq!(post("bad-id").await.unwrap().status(), 200);
        server.abort();
    }
    let trace = std::fs::read_dir(std::env::var_os("KARYON_RAFT_TRACE_DIR").unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("request-")
        })
        .expect("missing request trace");
    let text = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let text = std::fs::read_to_string(&trace).unwrap();
            if text.lines().count() >= 3 {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(!text.contains("private-"));
    let mut forwarded = None;
    for ((id, (before, applied)), line) in ids.into_iter().zip(commits).zip(text.lines().skip(1)) {
        let mut fields = line.split(',');
        assert_eq!(fields.next(), Some(id));
        let row = fields
            .by_ref()
            .take(9)
            .map(|v| v.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        assert!(row[0] > 0 && row[..6].is_sorted());
        assert_eq!(row[6], leader.node_id());
        assert!(before < row[7] && row[7] <= applied);
        assert_eq!(row[8], 200);
        let rpc = uuid::Uuid::parse_str(fields.next().unwrap()).unwrap();
        assert_eq!(rpc.is_nil(), id == ids[0]);
        if !rpc.is_nil() {
            forwarded = Some((rpc, row[7]));
        }
        assert_eq!(fields.collect::<Vec<_>>(), ["0"]);
    }
    let (rpc, position) = forwarded.unwrap();
    let path = std::fs::read_dir(std::env::var_os("KARYON_RAFT_TRACE_DIR").unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("forward-")
        })
        .unwrap();
    let rpc = rpc.simple().to_string();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let csv = std::fs::read_to_string(&path).unwrap();
            assert!(!csv.contains("private-"));
            let sides: std::collections::HashSet<_> = csv
                .lines()
                .filter(|l| l.starts_with(&rpc))
                .filter_map(|l| {
                    let fields: Vec<_> = l.split(',').collect();
                    if fields.len() != 18 {
                        return None;
                    }
                    assert_eq!(fields[5].parse::<u64>().unwrap(), position);
                    assert_eq!(fields[16..], ["ok", "0"]);
                    Some(fields[1])
                })
                .collect();
            if sides.contains("send") && sides.contains("serve") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for node in nodes {
        node.shutdown().await;
    }
}
