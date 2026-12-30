use async_trait::async_trait;
use karyon_broker::{
    BudgetAuthority, BudgetError, LocalSliceOpRecord, LocalSliceState, QuotaSliceConfig,
    QuotaSliceManager, SliceAuthority, SliceJournalStore, SqliteSliceJournal,
};
use karyon_schema::{
    BudgetPoolId, BudgetReservationRequest, BudgetSettlementRequest, BudgetSliceLease,
    BudgetSliceLeaseRequest, BudgetSliceReconcileRequest, BudgetSliceReturnRequest, CapsuleId,
    Epoch, Namespace, NodeId, OperationId,
};
use rusqlite::Connection;
use std::sync::Arc;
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
