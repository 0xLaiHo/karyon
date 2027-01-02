use async_trait::async_trait;
use karyon_broker::{
    BudgetAuthority, BudgetError, LocalSliceOpRecord, LocalSliceState, QuotaSliceConfig,
    QuotaSliceManager, SliceAuthority, SliceJournalStore, SqliteSliceJournal,
};
use karyon_control::{ControlCommand, ControlStateBudgetAuthority, StateEngine};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, BudgetReservationRequest, BudgetSettlementRequest,
    BudgetSliceLease, BudgetSliceLeaseRequest, BudgetSliceReconcileRequest,
    BudgetSliceReturnRequest, CapsuleId, Epoch, Namespace, NodeId, OperationId, PricingCatalog,
    SystemClock,
};
use rusqlite::Connection;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

// These are v0.1 journal rows. Keep the wire format independent of today's serializer.
const LEGACY_SLICE: &str = r#"{
    "lease": {
        "sliceId": "slice-1", "namespace": "team", "poolId": "pool-1", "nodeId": "node-1",
        "grantedMicroUsd": 100, "spentMicroUsd": 0, "returnedMicroUsd": 0,
        "pricingVersion": "v1", "leasedAtMs": 1000, "expiresAtMs": 4102444800000, "active": true
    },
    "local_reserved_micro_usd": 40, "local_spent_micro_usd": 0,
    "reconciled_spent_micro_usd": 0, "next_reconcile_seq": 1
}"#;

const LEGACY_OP: &str = r#"{
    "namespace": "team", "operation_id": "op-1", "slice_id": "slice-1", "pool_id": "pool-1",
    "capsule_id": "cap-1", "pricing_version": "v1", "reserved_micro_usd": 40,
    "actual_micro_usd": null, "settled": false
}"#;

struct LocalOnlyAuthority;

#[async_trait]
impl SliceAuthority for LocalOnlyAuthority {
    async fn lease_slice(
        &self,
        _: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        panic!("replaying a journaled operation must not lease new credit");
    }

    async fn reconcile_slice(
        &self,
        _: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        panic!("local settlement must not reconcile with Control");
    }

    async fn return_slice(
        &self,
        _: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError> {
        panic!("local settlement must not return the slice");
    }
}

fn reservation(id: &str, amount: u64) -> BudgetReservationRequest {
    BudgetReservationRequest {
        namespace: Namespace::new("team"),
        pool_id: BudgetPoolId::new("shared"),
        capsule_id: CapsuleId::new(format!("cap-{id}")),
        operation_id: OperationId::new(id),
        epoch: Epoch(1),
        pricing_version: PricingCatalog::default_catalog().version,
        conservative_max_micro_usd: amount,
    }
}

fn shared_pool(
    dir: &TempDir,
) -> Result<(Arc<StateEngine>, Arc<QuotaSliceManager>), Box<dyn std::error::Error>> {
    let engine = Arc::new(StateEngine::open(
        &dir.path().join("control.sqlite"),
        Arc::new(SystemClock),
    )?);
    engine.apply(ControlCommand::RegisterNode {
        node_id: NodeId::new("node-1"),
        instance_id: "instance-1".into(),
    })?;
    engine.apply(ControlCommand::CreateBudgetPool {
        spec: BudgetPoolSpec {
            pool_id: BudgetPoolId::new("shared"),
            namespace: Namespace::new("team"),
            max_cost_micro_usd: 5_000_000,
            pricing_version: PricingCatalog::default_catalog().version,
        },
    })?;
    let manager = open_manager(
        dir,
        Arc::new(ControlStateBudgetAuthority::new(engine.clone())),
    )?;
    Ok((engine, manager))
}

fn open_manager(
    dir: &TempDir,
    authority: Arc<dyn SliceAuthority>,
) -> Result<Arc<QuotaSliceManager>, BudgetError> {
    QuotaSliceManager::open(
        NodeId::new("node-1"),
        authority,
        Arc::new(SqliteSliceJournal::open(
            &dir.path().join("journal.sqlite"),
        )?),
        QuotaSliceConfig::default(),
    )
}

async fn settle_shared_capsules(
    engine: &StateEngine,
    manager: &Arc<QuotaSliceManager>,
) -> Result<BudgetSliceLease, Box<dyn std::error::Error>> {
    let lease = manager
        .lease_pool_slice(
            &Namespace::new("team"),
            &BudgetPoolId::new("shared"),
            100_000,
        )
        .await?;
    assert!(lease.capsule_id.is_none());
    // Settle in reverse order so the reconciliation order is independent of arrival.
    for (id, actual_micro_usd) in [("b", 6_789), ("a", 12_345)] {
        let req = reservation(id, 20_000);
        engine.apply(ControlCommand::RegisterCapsule {
            capsule_id: req.capsule_id.clone(),
            namespace: req.namespace.clone(),
            node_id: lease.node_id.clone(),
            budget_pool_id: req.pool_id.clone(),
            family_baseline_id: format!("baseline-{id}"),
            initial_generation_id: format!("gen-{id}"),
            epoch: req.epoch,
        })?;
        let receipt = manager.reserve_budget(req).await?;
        let settlement = BudgetSettlementRequest {
            namespace: receipt.namespace,
            pool_id: receipt.pool_id,
            capsule_id: receipt.capsule_id,
            operation_id: receipt.operation_id,
            actual_micro_usd,
        };
        assert!(!manager.settle_budget(settlement.clone()).await?.is_replay);
        assert!(manager.settle_budget(settlement).await?.is_replay);
    }
    Ok(lease)
}

fn assert_shared_spend(
    engine: &StateEngine,
    lease: &BudgetSliceLease,
    held: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = engine.get_budget_pool_state(&lease.pool_id)?.expect("pool");
    assert_eq!(pool.spent_micro_usd, 19_134);
    assert_eq!(pool.held_micro_usd, held);
    for (id, spent) in [("cap-a", 12_345), ("cap-b", 6_789)] {
        assert_eq!(
            engine.capsule_spent_micro_usd(&lease.namespace, &CapsuleId::new(id))?,
            spent
        );
    }
    Ok(())
}

#[tokio::test]
async fn shared_slice_attributes_each_capsule_once_across_reconcile_restart_and_return()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let lease = settle_shared_capsules(&engine, &manager).await?;
    manager.reconcile_pending().await?;
    assert_shared_spend(&engine, &lease, 80_866)?;
    drop(manager);

    let manager = open_manager(
        &dir,
        Arc::new(ControlStateBudgetAuthority::new(engine.clone())),
    )?;
    assert_eq!(manager.reconcile_pending().await?, 0);
    assert_shared_spend(&engine, &lease, 80_866)?;
    // All spend is already reconciled. Control still requires a zero-delta seal.
    assert_eq!(
        manager
            .return_unused_for_pool(&lease.namespace, &lease.pool_id)
            .await?,
        80_866
    );
    assert_shared_spend(&engine, &lease, 0)?;
    Ok(())
}

#[tokio::test]
async fn legacy_unpaid_operations_recover_owners_and_flush_only_the_matching_runtime()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let lease = settle_shared_capsules(&engine, &manager).await?;
    drop(manager);
    let journal = SqliteSliceJournal::open(&dir.path().join("journal.sqlite"))?;
    let mut slice = journal.load_active_slices()?.remove(0);
    slice.local_spent_by_capsule.clear();
    journal.save_slice(&slice, None)?;

    let client = Arc::new(ControlStateBudgetAuthority::new(engine.clone()));
    let manager = open_manager(&dir, client.clone())?;
    // A different runtime can have the same node, pool, capsule and operation IDs.
    let other = TempDir::new()?;
    let (other_engine, other_manager) = shared_pool(&other)?;
    settle_shared_capsules(&other_engine, &other_manager).await?;
    assert_eq!(
        QuotaSliceManager::reconcile_pending_for_authority(client).await?,
        1
    );
    assert_eq!(manager.reconcile_pending().await?, 0);
    assert_shared_spend(&engine, &lease, 80_866)?;
    assert_eq!(
        other_engine
            .get_budget_pool_state(&lease.pool_id)?
            .expect("pool")
            .spent_micro_usd,
        0
    );
    Ok(())
}

#[tokio::test]
async fn legacy_pending_pool_receipt_does_not_rebill_or_absorb_new_capsule_spend()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let lease = settle_shared_capsules(&engine, &manager).await?;
    drop(manager);
    let journal = SqliteSliceJournal::open(&dir.path().join("journal.sqlite"))?;
    let mut slice = journal.load_active_slices()?.remove(0);
    slice.local_spent_by_capsule.clear();
    // An old pool-only request committed, then more operations settled before restart.
    let control = Arc::new(ControlStateBudgetAuthority::new(engine.clone()));
    control
        .reconcile_slice(BudgetSliceReconcileRequest {
            namespace: lease.namespace.clone(),
            slice_id: lease.slice_id.clone(),
            seq: 1,
            spent_delta_micro_usd: 6_789,
            capsule_id: None,
            close_slice: false,
        })
        .await?;
    slice.pending_delta = Some(6_789);
    journal.save_slice(&slice, None)?;
    let manager = open_manager(&dir, control.clone())?;
    let mut req = reservation("a", 100);
    req.operation_id = OperationId::new("after-upgrade");
    manager.reserve_budget(req.clone()).await?;
    manager
        .settle_budget(BudgetSettlementRequest {
            namespace: req.namespace,
            operation_id: req.operation_id,
            pool_id: req.pool_id,
            capsule_id: req.capsule_id,
            actual_micro_usd: 76,
        })
        .await?;
    drop(manager);
    let manager = open_manager(&dir, control.clone())?;
    manager.reconcile_pending().await?;
    drop(manager);
    let manager = open_manager(&dir, control)?;
    assert_eq!(manager.reconcile_pending().await?, 0);
    assert_eq!(
        manager
            .return_unused_for_pool(&lease.namespace, &lease.pool_id)
            .await?,
        80_790
    );
    assert_eq!(
        engine
            .get_budget_pool_state(&lease.pool_id)?
            .expect("pool")
            .spent_micro_usd,
        19_210
    );
    assert_eq!(
        engine.capsule_spent_micro_usd(&lease.namespace, &CapsuleId::new("cap-a"))?,
        76
    );
    assert_eq!(
        engine.capsule_spent_micro_usd(&lease.namespace, &CapsuleId::new("cap-b"))?,
        0
    );
    Ok(())
}

// Commit to real Control, but lose the first reply for each sequence. Control only
// compares the amount on replay, so check the entire request here.
struct LostReplies {
    control: ControlStateBudgetAuthority,
    requests: Mutex<Vec<BudgetSliceReconcileRequest>>,
}

#[async_trait]
impl SliceAuthority for LostReplies {
    async fn lease_slice(
        &self,
        req: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        self.control.lease_slice(req).await
    }

    async fn reconcile_slice(
        &self,
        req: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        let lease = self.control.reconcile_slice(req.clone()).await?;
        let mut requests = self.requests.lock().expect("requests");
        let replay = requests.iter().any(|r| r.seq == req.seq);
        requests.push(req);
        if replay {
            Ok(lease)
        } else {
            Err(BudgetError::AuthorityUnavailable("lost reply".into()))
        }
    }

    async fn return_slice(
        &self,
        req: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError> {
        self.control.return_slice(req).await
    }
}

#[tokio::test]
async fn shared_slice_return_replays_each_lost_reply_and_seals_only_the_last_delta()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let lease = settle_shared_capsules(&engine, &manager).await?;
    drop(manager);
    let authority = Arc::new(LostReplies {
        control: ControlStateBudgetAuthority::new(engine.clone()),
        requests: Mutex::default(),
    });
    for _ in 0..2 {
        let manager = open_manager(&dir, authority.clone())?;
        assert!(matches!(
            manager
                .return_unused_for_pool(&lease.namespace, &lease.pool_id)
                .await,
            Err(BudgetError::AuthorityUnavailable(_))
        ));
        assert_eq!(
            manager.local_available_for_pool(&lease.namespace, &lease.pool_id),
            0
        );
    }
    let manager = open_manager(&dir, authority.clone())?;
    manager.reconcile_pending().await?;
    assert_eq!(manager.reconcile_pending().await?, 0);
    let expected = |seq, id: &str, amount, close_slice| BudgetSliceReconcileRequest {
        namespace: lease.namespace.clone(),
        slice_id: lease.slice_id.clone(),
        seq,
        spent_delta_micro_usd: amount,
        capsule_id: Some(CapsuleId::new(id)),
        close_slice,
    };
    let a = expected(1, "cap-a", 12_345, false);
    let b = expected(2, "cap-b", 6_789, true);
    assert_eq!(
        *authority.requests.lock().expect("requests"),
        [a.clone(), a, b.clone(), b]
    );
    assert_shared_spend(&engine, &lease, 0)?;
    Ok(())
}

#[tokio::test]
async fn fragmented_idle_credit_covers_a_larger_reservation_until_the_pool_is_spent()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let pool = BudgetPoolId::new("shared");
    // The first slice has 2,593,445 left, while Control can grant at most 2,400,000
    // more. Only returning idle credit can cover the child's single reservation.
    for (id, reserve, actual) in [
        ("parent", 2_600_000, 6_555),
        ("child", 2_700_000, 2_700_000),
        ("remainder", 2_293_445, 2_293_445),
    ] {
        let receipt = manager.reserve_budget(reservation(id, reserve)).await?;
        assert_eq!(receipt.reserved_micro_usd, reserve);
        assert!(!receipt.is_replay);
        manager
            .settle_budget(BudgetSettlementRequest {
                namespace: receipt.namespace,
                pool_id: receipt.pool_id,
                capsule_id: receipt.capsule_id,
                operation_id: receipt.operation_id,
                actual_micro_usd: actual,
            })
            .await?;
    }
    manager.reconcile_pending().await?;
    let state = engine.get_budget_pool_state(&pool)?.expect("shared pool");
    assert_eq!(state.spent_micro_usd, 5_000_000);
    assert_eq!(state.held_micro_usd, 0);
    assert!(matches!(
        manager.reserve_budget(reservation("exhausted", 1)).await,
        Err(BudgetError::Exceeded(_))
    ));
    Ok(())
}

#[tokio::test]
async fn fragmented_pool_stays_local_offline_and_admits_concurrent_retries_once()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (_, manager) = shared_pool(&dir)?;
    let req = reservation("retry", 5_000_000);
    for amount in [2_600_000, 2_400_000] {
        manager
            .lease_pool_slice(&req.namespace, &req.pool_id, amount)
            .await?;
    }
    manager.set_online(false);
    assert!(matches!(
        manager.reserve_budget(req.clone()).await,
        Err(BudgetError::AuthorityUnavailable(_))
    ));
    assert_eq!(
        manager.local_available_for_pool(&req.namespace, &req.pool_id),
        5_000_000
    );

    manager.set_online(true);
    let (a, b) = tokio::join!(
        manager.reserve_budget(req.clone()),
        manager.reserve_budget(req.clone())
    );
    assert_ne!(a?.is_replay, b?.is_replay);
    assert_eq!(
        manager.local_available_for_pool(&req.namespace, &req.pool_id),
        0
    );
    Ok(())
}

#[tokio::test]
async fn coalescing_skips_in_flight_and_ambiguous_reservations()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (engine, manager) = shared_pool(&dir)?;
    let req = reservation("in-flight", 200_000);
    manager
        .lease_pool_slice(&req.namespace, &req.pool_id, 3_000_000)
        .await?;
    manager.reserve_budget(req.clone()).await?;
    // The 2,800,000 free on this active slice must stay there. Control can
    // grant only 2,000,000, even after returning any other idle fragments.
    let child = reservation("child", 3_000_000);
    assert!(matches!(
        manager.reserve_budget(child.clone()).await,
        Err(BudgetError::Exceeded(_))
    ));
    manager.mark_operation_ambiguous(&req.namespace, &req.operation_id, [1; 32], "lost")?;
    assert!(matches!(
        manager.reserve_budget(child).await,
        Err(BudgetError::Exceeded(_))
    ));
    assert_eq!(manager.pending_ambiguous_ops().len(), 1);
    assert_eq!(
        manager
            .return_unused_for_pool(&req.namespace, &req.pool_id)
            .await?,
        2_000_000
    );
    let state = engine
        .get_budget_pool_state(&req.pool_id)?
        .expect("shared pool");
    assert_eq!(state.held_micro_usd, 3_000_000);
    Ok(())
}

#[tokio::test]
async fn broker_shutdown_releases_listener_quota_references()
-> Result<(), Box<dyn std::error::Error>> {
    use karyon_broker::{
        BrokerProxyConfig, BrokerProxyServer, CapsuleBrokerRegistry, CapsuleTokenSigner,
        ControlBudgetClient, Vault,
    };

    let dir = TempDir::new()?;
    let quota = QuotaSliceManager::open(
        NodeId::new("node-1"),
        Arc::new(LocalOnlyAuthority),
        Arc::new(SqliteSliceJournal::open(
            &dir.path().join("node-journal.sqlite"),
        )?),
        QuotaSliceConfig::default(),
    )?;
    let registry = Arc::new(CapsuleBrokerRegistry::new(
        CapsuleTokenSigner::generate(),
        dir.path().join("run"),
    )?);
    let proxy = Arc::new(
        BrokerProxyServer::new(
            registry.clone(),
            Arc::new(Vault::open(
                &dir.path().join("vault.sqlite"),
                Vault::generate_master_key(),
            )?),
            ControlBudgetClient::new(Arc::new(quota.clone())),
            BrokerProxyConfig::default_multi_upstream(),
        )?
        .with_slice_manager(quota.clone()),
    );
    registry.attach_proxy(&proxy)?;
    let baseline = Arc::strong_count(&quota);
    proxy.start_transparent_tcp("127.0.0.1:0".parse()?).await?;
    let transparent = Arc::strong_count(&quota);
    assert!(transparent > baseline);

    let id = CapsuleId::new("cap-1");
    registry
        .stage_capsule_origin(
            id.clone(),
            Namespace::new("team"),
            BudgetPoolId::new("pool"),
            Epoch(1),
            true,
        )
        .await?;
    let before_tcp = Arc::strong_count(&quota);
    #[cfg(unix)]
    assert!(before_tcp > transparent);
    proxy.spawn_capsule_listener(id.clone()).await?;
    assert!(Arc::strong_count(&quota) > before_tcp);

    // On the current-thread runtime, aborting without awaiting leaves the routers alive.
    proxy.shutdown().await;
    assert_eq!(Arc::strong_count(&quota), baseline);
    assert_eq!(proxy.listener_addr(&id).await, None);
    Ok(())
}

#[tokio::test]
async fn legacy_slice_journal_json_reloads_and_preserves_idempotent_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let path = dir.path().join("journal.sqlite");
    drop(SqliteSliceJournal::open(&path)?);
    {
        let conn = Connection::open(&path)?;
        conn.execute(
            "INSERT INTO node_budget_slices (slice_id, state_json, active) VALUES ('slice-1', ?1, 1)",
            [LEGACY_SLICE],
        )?;
        conn.execute(
            "INSERT INTO node_slice_ops (namespace, operation_id, op_json) VALUES ('team', 'op-1', ?1)",
            [LEGACY_OP],
        )?;
    }

    let journal = Arc::new(SqliteSliceJournal::open(&path)?);
    let manager = QuotaSliceManager::open(
        NodeId::new("node-1"),
        Arc::new(LocalOnlyAuthority),
        journal.clone(),
        QuotaSliceConfig::default(),
    )?;
    let request = BudgetReservationRequest {
        namespace: Namespace::new("team"),
        operation_id: OperationId::new("op-1"),
        pool_id: BudgetPoolId::new("pool-1"),
        capsule_id: CapsuleId::new("cap-1"),
        epoch: Epoch(1),
        pricing_version: "v1".into(),
        conservative_max_micro_usd: 40,
    };
    let available = || manager.local_available_for_pool(&request.namespace, &request.pool_id);
    assert_eq!(available(), 60);

    let replay = manager.reserve_budget(request.clone()).await?;
    assert!(replay.is_replay);
    assert_eq!(replay.reserved_micro_usd, 40);
    let conflict = manager
        .reserve_budget(BudgetReservationRequest {
            conservative_max_micro_usd: 41,
            ..request.clone()
        })
        .await;
    assert!(matches!(conflict, Err(BudgetError::Conflict(_))));
    assert_eq!(available(), 60);

    let receipt = manager
        .settle_budget(BudgetSettlementRequest {
            namespace: request.namespace.clone(),
            operation_id: request.operation_id,
            pool_id: request.pool_id.clone(),
            capsule_id: request.capsule_id,
            actual_micro_usd: 15,
        })
        .await?;
    assert!(!receipt.is_replay);
    assert_eq!(available(), 85);

    let slices = journal.load_active_slices()?;
    let [slice] = slices.as_slice() else {
        panic!("expected one persisted slice, got {slices:?}");
    };
    assert_eq!(slice.local_spent_micro_usd, 15);
    assert_eq!(slice.local_reserved_micro_usd, 0);
    assert_eq!(
        slice.local_spent_micro_usd
            + slice.local_reserved_micro_usd
            + available()
            + slice.lease.returned_micro_usd,
        slice.lease.granted_micro_usd,
    );
    let ops = journal.load_ops()?;
    let [op] = ops.as_slice() else {
        panic!("expected one persisted operation, got {ops:?}");
    };
    assert!(op.settled);
    assert_eq!(op.actual_micro_usd, Some(15));
    Ok(())
}

#[test]
fn sqlite_slice_journal_persists_slice_and_op_atomically() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let path = dir.path().join("journal.sqlite");
    let journal = SqliteSliceJournal::open(&path)?;
    let slice: LocalSliceState = serde_json::from_str(LEGACY_SLICE)?;
    let op: LocalSliceOpRecord = serde_json::from_str(LEGACY_OP)?;
    journal.save_slice(&slice, Some(&op))?;
    Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER reject_op BEFORE INSERT ON node_slice_ops
         BEGIN SELECT RAISE(ABORT, 'injected op failure'); END;",
    )?;

    let mut settled_slice = slice.clone();
    settled_slice.local_reserved_micro_usd = 0;
    settled_slice.local_spent_micro_usd = 15;
    let mut settled_op = op.clone();
    settled_op.actual_micro_usd = Some(15);
    settled_op.settled = true;
    let error = journal
        .save_slice(&settled_slice, Some(&settled_op))
        .unwrap_err();
    assert!(error.to_string().contains("injected op failure"), "{error}");

    drop(journal);
    let reopened = SqliteSliceJournal::open(&path)?;
    assert_eq!(reopened.load_active_slices()?, vec![slice]);
    assert_eq!(reopened.load_ops()?, vec![op]);
    Ok(())
}
