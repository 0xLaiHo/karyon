use async_trait::async_trait;
use http::{HeaderMap, HeaderValue};
use karyon_broker::{
    BrokerError, ControlBudgetClient, OAuthRefresher, OAuthTokenManager, RefreshedOAuthTokens,
    Vault, redact_headers_and_json, secret_fingerprint,
};
use karyon_control::{ControlCommand, ControlStateBudgetAuthority, StateEngine};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, BudgetReservationRequest, BudgetSettlementRequest, CapsuleId,
    Clock, Epoch, ManualTestClock, Namespace, NodeId, OperationId, PricingCatalog,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Barrier;
use zeroize::Zeroizing;

struct BudgetCluster {
    _tmp: tempfile::TempDir,
    db_path: PathBuf,
    clock: Arc<ManualTestClock>,
    engine: Arc<StateEngine>,
    upstream_dispatches: Arc<AtomicUsize>,
    namespace: Namespace,
}

#[derive(Clone)]
struct TestBrokerClient {
    budget: ControlBudgetClient,
    upstream_dispatches: Arc<AtomicUsize>,
    namespace: Namespace,
    pool_id: BudgetPoolId,
}

#[derive(Clone, Debug)]
struct AcceptedOp {
    namespace: Namespace,
    operation_id: OperationId,
    pool_id: BudgetPoolId,
    capsule_id: CapsuleId,
    epoch: Epoch,
    reserved_micro_usd: u64,
}

impl TestBrokerClient {
    async fn request_with_reservation(
        &self,
        capsule_id: CapsuleId,
        epoch: Epoch,
        operation_id: OperationId,
        conservative_max_micro_usd: u64,
    ) -> Result<AcceptedOp, karyon_broker::BudgetError> {
        let receipt = self
            .budget
            .reserve(BudgetReservationRequest {
                namespace: self.namespace.clone(),
                operation_id: operation_id.clone(),
                pool_id: self.pool_id.clone(),
                capsule_id: capsule_id.clone(),
                epoch,
                pricing_version: PricingCatalog::default_catalog().version,
                conservative_max_micro_usd,
            })
            .await?;

        // Upstream is ONLY contacted AFTER positive Control admission (ADR-0009)!
        if !receipt.is_replay {
            self.upstream_dispatches.fetch_add(1, Ordering::SeqCst);
        }

        Ok(AcceptedOp {
            namespace: receipt.namespace,
            operation_id: receipt.operation_id,
            pool_id: receipt.pool_id,
            capsule_id: receipt.capsule_id,
            epoch: receipt.epoch,
            reserved_micro_usd: receipt.reserved_micro_usd,
        })
    }
}

impl BudgetCluster {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("control.sqlite");
        let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
        let engine = Arc::new(StateEngine::open(&db_path, clock.clone()).expect("open engine"));
        Self {
            _tmp: tmp,
            db_path,
            clock,
            engine,
            upstream_dispatches: Arc::new(AtomicUsize::new(0)),
            namespace: Namespace::new("team-alpha"),
        }
    }

    fn create_pool(&self, pool_id: &str, max_cost_micro_usd: u64) -> BudgetPoolId {
        let pid = BudgetPoolId::new(pool_id);
        self.engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: pid.clone(),
                    namespace: self.namespace.clone(),
                    max_cost_micro_usd,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .expect("create pool");
        pid
    }

    fn register_capsule(
        &self,
        node_name: &str,
        capsule_name: &str,
        pool_id: &BudgetPoolId,
    ) -> (CapsuleId, Epoch) {
        let node_id = NodeId::new(node_name);
        let epoch = match self
            .engine
            .apply(ControlCommand::RegisterNode {
                node_id: node_id.clone(),
                instance_id: format!("inst-{node_name}"),
            })
            .expect("register node")
        {
            karyon_control::CommandOutput::NodeRegistered { epoch, .. } => epoch,
            other => panic!("unexpected register node output: {other:?}"),
        };
        let cap_id = CapsuleId::new(capsule_name);
        self.engine
            .apply(ControlCommand::RegisterCapsule {
                capsule_id: cap_id.clone(),
                namespace: self.namespace.clone(),
                node_id,
                budget_pool_id: pool_id.clone(),
                family_baseline_id: format!("base-{capsule_name}"),
                initial_generation_id: format!("gen0-{capsule_name}"),
                epoch,
            })
            .expect("register capsule");
        (cap_id, epoch)
    }

    fn broker_client(&self, pool_id: &BudgetPoolId) -> TestBrokerClient {
        let authority = Arc::new(ControlStateBudgetAuthority::new(self.engine.clone()));
        TestBrokerClient {
            budget: ControlBudgetClient::new(authority),
            upstream_dispatches: self.upstream_dispatches.clone(),
            namespace: self.namespace.clone(),
            pool_id: pool_id.clone(),
        }
    }

    fn restart_control(&mut self) {
        self.engine =
            Arc::new(StateEngine::open(&self.db_path, self.clock.clone()).expect("reopen engine"));
    }

    fn spent_and_held(&self, pool_id: &BudgetPoolId) -> (u64, u64) {
        let state = self
            .engine
            .get_budget_pool_state(pool_id)
            .expect("pool state")
            .expect("pool exists");
        (state.spent_micro_usd, state.held_micro_usd)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_brokers_compete_for_one_authoritative_reservation() {
    let mut h = BudgetCluster::new();
    let pool = h.create_pool("pool-shared", 1_000_000);
    let (capsule_a, epoch_a) = h.register_capsule("node-a", "cap_replica_a", &pool);
    let (capsule_b, epoch_b) = h.register_capsule("node-b", "cap_replica_b", &pool);

    // Two independent Node Broker clients sharing the sole authoritative Control SQLite ledger
    let broker_a = h.broker_client(&pool);
    let broker_b = h.broker_client(&pool);

    let start = Arc::new(Barrier::new(2));
    let attempt =
        |client: TestBrokerClient, cap: CapsuleId, epoch: Epoch, op: &str, bar: Arc<Barrier>| {
            let op_id = OperationId::new(op);
            async move {
                bar.wait().await;
                client
                    .request_with_reservation(cap, epoch, op_id, 700_000)
                    .await
            }
        };

    let (a, b) = tokio::join!(
        attempt(broker_a, capsule_a, epoch_a, "op-a", start.clone()),
        attempt(broker_b, capsule_b, epoch_b, "op-b", start),
    );

    let accepted = match (a, b) {
        (Ok(r), Err(karyon_broker::BudgetError::Exceeded(_)))
        | (Err(karyon_broker::BudgetError::Exceeded(_)), Ok(r)) => r,
        other => panic!("expected strictly one admitted request and one Exceeded, got {other:?}"),
    };
    assert_eq!(h.upstream_dispatches.load(Ordering::SeqCst), 1);

    // Restart Control from SQLite WAL FULL and verify the reservation hold survived!
    h.restart_control();
    assert_eq!(h.spent_and_held(&pool), (0, 700_000));

    let post_restart_client = h.broker_client(&pool);
    // Replay identical reservation -> idempotent, zero extra hold, zero extra upstream dispatch
    let replay = post_restart_client
        .budget
        .reserve(BudgetReservationRequest {
            namespace: accepted.namespace.clone(),
            operation_id: accepted.operation_id.clone(),
            pool_id: accepted.pool_id.clone(),
            capsule_id: accepted.capsule_id.clone(),
            epoch: accepted.epoch,
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: accepted.reserved_micro_usd,
        })
        .await
        .expect("idempotent replay reserve");
    assert!(replay.is_replay);
    assert_eq!(h.spent_and_held(&pool), (0, 700_000));

    // Reusing the same operation_id with conflicting parameters MUST fail with Conflict
    let conflict = post_restart_client
        .budget
        .reserve(BudgetReservationRequest {
            namespace: accepted.namespace.clone(),
            operation_id: accepted.operation_id.clone(),
            pool_id: accepted.pool_id.clone(),
            capsule_id: accepted.capsule_id.clone(),
            epoch: accepted.epoch,
            pricing_version: PricingCatalog::default_catalog().version,
            conservative_max_micro_usd: 500_000,
        })
        .await;
    assert!(
        matches!(conflict, Err(karyon_broker::BudgetError::Conflict(_))),
        "expected Conflict on mismatched reused operation_id, got {conflict:?}"
    );

    // Settle twice with the same actual spend -> strictly idempotent!
    let settle_req = BudgetSettlementRequest {
        namespace: accepted.namespace.clone(),
        operation_id: accepted.operation_id.clone(),
        pool_id: accepted.pool_id.clone(),
        capsule_id: accepted.capsule_id.clone(),
        actual_micro_usd: 300_000,
    };
    let s1 = post_restart_client
        .budget
        .settle(settle_req.clone())
        .await
        .expect("first settle");
    assert!(!s1.is_replay);
    let s2 = post_restart_client
        .budget
        .settle(settle_req)
        .await
        .expect("second idempotent settle");
    assert!(s2.is_replay);

    assert_eq!(h.spent_and_held(&pool), (300_000, 0));
    assert_eq!(h.upstream_dispatches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn capsule_cap_enforced_offline_fails_closed_and_unconfirmed_stays_held() {
    let mut h = BudgetCluster::new();
    let pool = h.create_pool("pool-large", 2_000_000);
    let (cap_a, epoch_a) = h.register_capsule("node-1", "cap_tight", &pool);
    let (cap_b, epoch_b) = h.register_capsule("node-1", "cap_loose", &pool);

    // Set individual Capsule cap of 500_000 micro-USD while pool has 2_000_000
    h.engine
        .apply(ControlCommand::SetCapsuleBudgetLimit {
            capsule_id: cap_a.clone(),
            max_cost_micro_usd: Some(500_000),
        })
        .expect("set cap limit");

    let client = h.broker_client(&pool);

    // 1. Pool has plenty of balance (2_000_000), but Capsule A's cap (500_000) blocks 600_000
    let over_cap = client
        .request_with_reservation(cap_a.clone(), epoch_a, OperationId::new("op-over"), 600_000)
        .await;
    assert!(matches!(
        over_cap,
        Err(karyon_broker::BudgetError::Exceeded(_))
    ));
    assert_eq!(h.upstream_dispatches.load(Ordering::SeqCst), 0);

    // 2. Capsule A reserves 400_000, then upstream reply is lost/unconfirmed -> NEVER settled
    client
        .request_with_reservation(
            cap_a.clone(),
            epoch_a,
            OperationId::new("op-unconfirmed"),
            400_000,
        )
        .await
        .expect("400k within cap");
    assert_eq!(h.upstream_dispatches.load(Ordering::SeqCst), 1);

    // Restart Control -> unconfirmed reservation remains durably HELD
    h.restart_control();
    let unsettled = h
        .engine
        .list_unsettled_reservations(&pool)
        .expect("list unsettled");
    assert_eq!(unsettled.len(), 1);
    assert_eq!(unsettled[0].reserved_micro_usd, 400_000);
    assert_eq!(
        h.engine.get_capsule_budget_state(&cap_a).expect("cap state"),
        (Some(500_000), 0, 400_000)
    );

    // Capsule A cannot reserve another 200_000 because 400k held + 200k > 500k cap
    let client2 = h.broker_client(&pool);
    let second_a = client2
        .request_with_reservation(
            cap_a.clone(),
            epoch_a,
            OperationId::new("op-second-a"),
            200_000,
        )
        .await;
    assert!(matches!(
        second_a,
        Err(karyon_broker::BudgetError::Exceeded(_))
    ));

    // Capsule B (no per-capsule cap) CAN still draw from the remaining shared pool balance
    client2
        .request_with_reservation(
            cap_b.clone(),
            epoch_b,
            OperationId::new("op-b-ok"),
            1_000_000,
        )
        .await
        .expect("cap B allowed");

    // 3. Stale Epoch MUST be rejected with StaleEpoch
    let stale = client2
        .request_with_reservation(
            cap_b.clone(),
            Epoch(epoch_b.0 + 99),
            OperationId::new("op-stale"),
            10_000,
        )
        .await;
    assert!(matches!(
        stale,
        Err(karyon_broker::BudgetError::StaleEpoch(_))
    ));

    // 4. Disconnected Control -> Broker client fails CLOSED, never minting unbacked local credit
    client2.budget.set_online(false);
    let offline = client2
        .request_with_reservation(cap_b, epoch_b, OperationId::new("op-offline"), 10_000)
        .await;
    assert!(matches!(
        offline,
        Err(karyon_broker::BudgetError::AuthorityUnavailable(_))
    ));
}

struct CountingMockRefresher {
    calls: AtomicUsize,
    clock: Arc<ManualTestClock>,
}

#[async_trait]
impl OAuthRefresher for CountingMockRefresher {
    async fn refresh(
        &self,
        _provider: &str,
        refresh_token: &str,
    ) -> Result<RefreshedOAuthTokens, BrokerError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        // Simulate real upstream network RTT so all 20 callers collide on the KeyedMutex
        tokio::time::sleep(Duration::from_millis(30)).await;
        Ok(RefreshedOAuthTokens {
            access_token: Zeroizing::new(format!("oauth-access-fresh-{n}")),
            refresh_token: Some(Zeroizing::new(format!("{refresh_token}-rot-{n}"))),
            expires_at_ms: self.clock.now_ms() + 3_600_000,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_encrypts_at_rest_and_20_way_single_flight_oauth_refresh() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vault_path = tmp.path().join("vault.sqlite");
    let key = Vault::generate_master_key();
    let ns = Namespace::new("prod");

    let secret_plaintext = "sk-ant-very-secret-token-xyz987";
    let refresh_plaintext = "rt-super-sensitive-001";

    let fp = secret_fingerprint(secret_plaintext);
    assert!(fp.starts_with("fp-"));
    assert_eq!(fp.len(), 11);
    assert_eq!(fp, secret_fingerprint(secret_plaintext));

    let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
    {
        let vault = Vault::open(&vault_path, key).expect("open vault");
        let meta = vault
            .put_secret(
                &ns,
                "claude-oauth",
                "anthropic",
                secret_plaintext,
                Some(refresh_plaintext),
                Some(clock.now_ms() - 1_000), // already expired
            )
            .expect("put secret");
        assert_eq!(meta.fingerprint, fp);
    }

    // Verify raw SQLite & WAL files on disk NEVER contain plaintext secret or refresh token
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", vault_path.display()));
        if p.exists() {
            let raw = std::fs::read(&p).expect("read sqlite file");
            assert!(
                !raw.windows(secret_plaintext.len())
                    .any(|w| w == secret_plaintext.as_bytes()),
                "plaintext access token leaked into {}",
                p.display()
            );
            assert!(
                !raw.windows(refresh_plaintext.len())
                    .any(|w| w == refresh_plaintext.as_bytes()),
                "plaintext refresh token leaked into {}",
                p.display()
            );
        }
    }

    // Wrong master key must fail AEAD decryption cleanly
    let wrong_vault = Vault::open(&vault_path, Vault::generate_master_key()).expect("open wrong");
    assert!(wrong_vault.get_secret(&ns, "claude-oauth").is_err());

    // Reopen with valid key and run 20-way concurrent single-flight OAuth refresh
    let vault = Arc::new(Vault::open(&vault_path, key).expect("reopen vault"));
    let refresher = Arc::new(CountingMockRefresher {
        calls: AtomicUsize::new(0),
        clock: clock.clone(),
    });
    let mgr = Arc::new(OAuthTokenManager::new(
        vault.clone(),
        refresher.clone(),
        clock.clone(),
    ));

    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::with_capacity(20);
    for _ in 0..20 {
        let mgr = mgr.clone();
        let bar = barrier.clone();
        let ns = ns.clone();
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            mgr.get_valid_access_token(&ns, "claude-oauth").await
        }));
    }

    for h in handles {
        let active = h.await.expect("join").expect("valid token");
        assert_eq!(active.access_token.as_str(), "oauth-access-fresh-1");
        assert_eq!(active.fingerprint, secret_fingerprint("oauth-access-fresh-1"));
    }
    assert_eq!(
        refresher.calls.load(Ordering::SeqCst),
        1,
        "20 concurrent callers on expired OAuth token must trigger strictly ONE upstream refresh"
    );

    // Subsequent call before expiry hits Vault fast path with 0 extra refreshes
    let cached = mgr
        .get_valid_access_token(&ns, "claude-oauth")
        .await
        .expect("cached token");
    assert_eq!(cached.access_token.as_str(), "oauth-access-fresh-1");
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn redaction_scrubs_headers_nested_json_and_known_secrets() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer kry_cap_secret_jwt_payload"),
    );
    headers.insert("x-api-key", HeaderValue::from_static("sk-ant-real-key-42"));
    headers.insert(
        "x-custom-note",
        HeaderValue::from_static("saw host_only_secret_999 and disk-usage ok"),
    );

    let body = serde_json::json!({
        "model": "claude-sonnet-5-5",
        "nested": {
            "access_token": "tok_nested_secret",
            "note": "leaked ghp_1234567890abcdef and disk-space healthy"
        },
        "client_secret": "cs-very-secret"
    });

    let (safe_headers, safe_body) =
        redact_headers_and_json(&headers, Some(&body), &["host_only_secret_999"]);
    let safe_body = safe_body.expect("body present");
    let serialized = serde_json::to_string(&safe_body).expect("serialize");

    assert_eq!(
        safe_headers.get("authorization").map(String::as_str),
        Some(format!("[REDACTED:{}]", secret_fingerprint("kry_cap_secret_jwt_payload")).as_str())
    );
    assert_eq!(
        safe_headers.get("x-api-key").map(String::as_str),
        Some(format!("[REDACTED:{}]", secret_fingerprint("sk-ant-real-key-42")).as_str())
    );
    let custom = safe_headers.get("x-custom-note").expect("custom header");
    assert!(!custom.contains("host_only_secret_999"));
    assert!(custom.contains(&secret_fingerprint("host_only_secret_999")));
    assert!(custom.contains("disk-usage ok"));

    assert!(!serialized.contains("tok_nested_secret"));
    assert!(!serialized.contains("ghp_1234567890abcdef"));
    assert!(!serialized.contains("cs-very-secret"));
    assert!(serialized.contains("disk-space healthy"));
    assert!(serialized.contains("claude-sonnet-5-5"));
}
