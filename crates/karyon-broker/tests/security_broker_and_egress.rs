use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use karyon_broker::{
    BROKER_AUDIENCE, BrokerProxyConfig, BrokerProxyServer, CapsuleBrokerRegistry,
    CapsuleTokenSigner, ConnectDialer, ControlBudgetClient, DnsResolver, EgressConnectProxy, Vault,
};
use karyon_control::{ControlCommand, ControlStateBudgetAuthority, StateEngine};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, CapsuleId, CapsuleTokenClaims, Epoch, Namespace, NodeId,
    PricingCatalog, SecurityPolicy, SystemClock,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn setup_broker_fixture(
    pool_limit_micro_usd: u64,
) -> (
    tempfile::TempDir,
    Arc<StateEngine>,
    Arc<CapsuleBrokerRegistry>,
    Arc<Vault>,
    BrokerProxyServer,
    SocketAddr,
    String,
    Arc<AtomicUsize>,
    String,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock))
            .expect("open state engine"),
    );
    let ns = Namespace::new("team-sec");
    let pool_id = BudgetPoolId::new("pool-sec");
    let cap_id = CapsuleId::new("cap-sec-1");
    engine
        .apply(ControlCommand::RegisterNode {
            node_id: NodeId::new("node-sec"),
            instance_id: "inst-sec".into(),
        })
        .expect("register node");
    engine
        .apply(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: pool_limit_micro_usd,
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })
        .expect("create budget pool");
    engine
        .apply(ControlCommand::RegisterCapsule {
            capsule_id: cap_id.clone(),
            namespace: ns.clone(),
            node_id: NodeId::new("node-sec"),
            budget_pool_id: pool_id.clone(),
            family_baseline_id: "base-0".into(),
            initial_generation_id: "gen-0".into(),
            epoch: Epoch(1),
        })
        .expect("register capsule");

    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let calls_c = upstream_calls.clone();
    let app = Router::new()
        .route(
            "/v1/messages",
            post(move || {
                let calls = calls_c.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        serde_json::json!({
                            "id": format!("msg_{n}"),
                            "model": "claude-sonnet-5-5",
                            "usage": { "input_tokens": 100, "output_tokens": 50 }
                        })
                        .to_string(),
                    )
                }
            }),
        )
        .route(
            "/v1/chat/completions",
            post({
                let calls_c2 = upstream_calls.clone();
                move || {
                    let calls = calls_c2.clone();
                    async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            serde_json::json!({
                                "id": format!("chat_{n}"),
                                "model": "gpt-5",
                                "usage": { "prompt_tokens": 100, "completion_tokens": 50 }
                            })
                            .to_string(),
                        )
                    }
                }
            }),
        );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_url = format!("http://{up_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, app).await;
    });

    let signer = CapsuleTokenSigner::generate();
    let registry = Arc::new(
        CapsuleBrokerRegistry::new_with_verifier(signer.verifier(), tmp.path().join("run"))
            .expect("registry"),
    );
    registry
        .stage_capsule_origin(cap_id.clone(), ns.clone(), pool_id.clone(), Epoch(1), true)
        .await
        .expect("stage origin");

    let vault = Arc::new(
        Vault::open(
            &tmp.path().join("vault.sqlite"),
            Vault::generate_master_key(),
        )
        .expect("vault"),
    );
    vault
        .put_secret(&ns, "llm-cred", "openai", "sk-secret-upstream", None, None)
        .expect("put secret");

    let cfg = BrokerProxyConfig::single_upstream(&up_url, "llm-cred");
    let budget =
        ControlBudgetClient::new(Arc::new(ControlStateBudgetAuthority::new(engine.clone())));
    let proxy =
        BrokerProxyServer::new(registry.clone(), vault.clone(), budget, cfg).expect("proxy");
    let addr = proxy
        .spawn_capsule_listener(cap_id.clone())
        .await
        .expect("listener");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let tok = signer
        .mint(&CapsuleTokenClaims {
            sub: cap_id,
            namespace: ns,
            budget_pool_id: pool_id,
            epoch: Epoch(1),
            aud: BROKER_AUDIENCE.to_owned(),
            iat_ms: now_ms,
            exp_ms: now_ms + 3_600_000,
        })
        .expect("mint token");

    (
        tmp,
        engine,
        registry,
        vault,
        proxy,
        addr,
        tok,
        upstream_calls,
        up_url,
    )
}

#[tokio::test]
async fn k18_guest_cannot_lower_budget_reservation_via_header_or_zero_max_tokens() {
    // Pool has only 20_000 micro-USD ($0.02); default claude-sonnet-5-5 reservation (4096 out)
    // is ~61_440 micro-USD -> must be rejected with 402 even when guest spoofs reserve header = 1!
    let (_tmp, _engine, _reg, _vault, _proxy, addr, tok, calls, _up_url) =
        setup_broker_fixture(20_000).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let r1 = client
        .post(format!("http://{addr}/v1/messages"))
        .bearer_auth(&tok)
        .header("x-karyon-reserve-micro-usd", "1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-5-5",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r1.status(),
        StatusCode::PAYMENT_REQUIRED,
        "guest x-karyon-reserve-micro-usd: 1 MUST NOT lower server conservative estimate (K18)"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Even with a huge prompt + max_tokens=0 + reserve header=1, server floor rejects it!
    let huge_prompt = "A".repeat(120_000);
    let r2 = client
        .post(format!("http://{addr}/v1/messages"))
        .bearer_auth(&tok)
        .header("x-karyon-reserve-micro-usd", "1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-5-5",
            "max_tokens": 0,
            "messages": [{"role": "user", "content": huge_prompt}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // A genuinely small request within the 20_000 micro-USD budget succeeds
    let r3 = client
        .post(format!("http://{addr}/v1/messages"))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "model": "claude-sonnet-5-5",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "short"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn k19_idempotent_operation_id_never_double_dispatches_and_rejects_payload_mismatch() {
    let (_tmp, engine, registry, vault, _proxy, addr, tok, calls, up_url) =
        setup_broker_fixture(1_000_000).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let payload = serde_json::json!({
        "model": "gpt-5",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "first request"}]
    });

    // 1. Initial call dispatches upstream exactly once
    let r1 = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(&tok)
        .header("x-karyon-operation-id", "op-k19-idem")
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let body1 = r1.text().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Identical replay returns cached response with ZERO additional upstream dispatch!
    let r2 = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(&tok)
        .header("x-karyon-operation-id", "op-k19-idem")
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers()
            .get("x-karyon-idempotent-replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(r2.text().await.unwrap(), body1);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "exact replay MUST NOT call upstream a second time (K19)"
    );

    // 3. Reusing the same operation_id with a DIFFERENT payload returns 409 Conflict!
    let different = serde_json::json!({
        "model": "gpt-5",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "DIFFERENT PAYLOAD"}]
    });
    let r3 = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(&tok)
        .header("x-karyon-operation-id", "op-k19-idem")
        .json(&different)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::CONFLICT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 4. Simulated Broker restart (empty in-memory dispatch map, same durable Control ledger):
    // Control returns `is_replay = true` -> Broker refuses to double-dispatch upstream!
    let restarted_proxy = BrokerProxyServer::new(
        registry,
        vault,
        ControlBudgetClient::new(Arc::new(ControlStateBudgetAuthority::new(engine))),
        BrokerProxyConfig::single_upstream(&up_url, "llm-cred"),
    )
    .expect("restarted proxy");
    let addr2 = restarted_proxy
        .spawn_capsule_listener(CapsuleId::new("cap-sec-1"))
        .await
        .expect("listener 2");
    let r4 = client
        .post(format!("http://{addr2}/v1/chat/completions"))
        .bearer_auth(&tok)
        .header("x-karyon-operation-id", "op-k19-idem")
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r4.status(),
        StatusCode::CONFLICT,
        "post-restart ledger replay must NOT re-dispatch to upstream (K19)"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct CountingDnsResolver {
    lookups: Arc<AtomicUsize>,
    result_ip: IpAddr,
}

#[async_trait]
impl DnsResolver for CountingDnsResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(vec![self.result_ip])
    }
}

struct MockDialer(SocketAddr);

#[async_trait]
impl ConnectDialer for MockDialer {
    async fn connect(&self, _pinned_addr: SocketAddr) -> Result<TcpStream, std::io::Error> {
        TcpStream::connect(self.0).await
    }
}

async fn send_connect(proxy_addr: SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn k20_egress_proxy_enforces_allowlist_before_dns_resolution() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move { while let Ok((_s, _)) = echo.accept().await {} });

    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(CountingDnsResolver {
        lookups: lookups.clone(),
        result_ip: "93.184.216.34".parse().unwrap(),
    });
    let policy = SecurityPolicy::with_egress(&["api.github.com"]);
    let proxy = EgressConnectProxy::start(policy, true, resolver, Arc::new(MockDialer(echo_addr)))
        .await
        .unwrap();

    // 1. Disallowed domain (DNS exfiltration attempt) -> 403 AND ZERO DNS lookups!
    let r1 = send_connect(proxy.local_addr(), "stolen-secret.attacker.invalid:443").await;
    assert!(r1.starts_with("HTTP/1.1 403"), "got {r1}");
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        0,
        "denied host must trigger ZERO DNS lookups (K20)"
    );

    // 2. Allowed host but disallowed port -> 403 AND ZERO DNS lookups!
    let r2 = send_connect(proxy.local_addr(), "api.github.com:8080").await;
    assert!(r2.starts_with("HTTP/1.1 403"), "got {r2}");
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        0,
        "wrong port must trigger ZERO DNS lookups (K20)"
    );

    // 3. Allowed host + port -> resolves DNS exactly once and connects!
    let r3 = send_connect(proxy.local_addr(), "api.github.com:443").await;
    assert!(r3.starts_with("HTTP/1.1 200"), "got {r3}");
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pr3c_mid_stream_sse_drop_persists_failed_ambiguous_across_node_restart_and_reconciles() {
    use axum::body::{Body, Bytes};
    use futures::{StreamExt, stream};
    use karyon_broker::quota_slice::LocalOpDispatchState;
    use karyon_broker::{
        BudgetAuthority, BudgetError, QuotaSliceConfig, QuotaSliceManager, SliceJournalStore,
        SqliteSliceJournal,
    };
    use karyon_control::command::{
        CommandOutput, ReconcileUnknownBudgetSpendRequest, UnknownSpendStatus,
    };
    use karyon_schema::{BudgetSettlementRequest, OperationId};
    use sha2::{Digest, Sha256};

    let (tmp, engine, registry, vault, fixture_proxy, _, token, _, _) =
        setup_broker_fixture(500_000).await;
    drop(fixture_proxy);
    let calls = Arc::new(AtomicUsize::new(0));
    let interrupt = Arc::new(tokio::sync::Notify::new());
    let app = Router::new().route(
        "/v1/messages",
        post({
            let calls = calls.clone();
            let interrupt = interrupt.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                let interrupt = interrupt.clone();
                async move {
                    let first = stream::once(async {
                        Ok(Bytes::from_static(b"data: {\"type\":\"ping\"}\n\n"))
                    });
                    let truncated = stream::once(async move {
                        interrupt.notified().await;
                        Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "provider disconnected",
                        ))
                    });
                    (
                        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(first.chain(truncated)),
                    )
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let ns = Namespace::new("team-sec");
    let pool = BudgetPoolId::new("pool-sec");
    let capsule = CapsuleId::new("cap-sec-1");
    let op = OperationId::new("pr3c-truncated-sse");
    let path = tmp.path().join("node-journal.sqlite");
    let open_manager = || {
        QuotaSliceManager::open(
            NodeId::new("node-sec"),
            Arc::new(ControlStateBudgetAuthority::new(engine.clone())),
            Arc::new(SqliteSliceJournal::open(&path).unwrap()),
            QuotaSliceConfig::default(),
        )
        .unwrap()
    };
    let make_proxy = |quota: &Arc<QuotaSliceManager>| {
        BrokerProxyServer::new(
            registry.clone(),
            vault.clone(),
            ControlBudgetClient::new(Arc::new(quota.clone())),
            BrokerProxyConfig::single_upstream(&base, "llm-cred"),
        )
        .unwrap()
    };
    let quota = open_manager();
    let lease = quota.lease_pool_slice(&ns, &pool, 100_000).await.unwrap();
    quota.set_online(false);
    // The daemon constructs its proxy with the budget client alone. Exercise its registry fallback.
    let proxy = make_proxy(&quota);
    let addr = proxy.spawn_capsule_listener(capsule.clone()).await.unwrap();
    let payload = serde_json::json!({
        "model": "claude-sonnet-5-5", "max_tokens": 128, "stream": true,
        "messages": [{"role":"user", "content":"hello"}]
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let post = |addr, payload: &serde_json::Value| {
        client
            .post(format!("http://{addr}/v1/messages"))
            .bearer_auth(&token)
            .header("x-karyon-operation-id", &op.0)
            .json(payload)
    };
    let mut response = post(addr, &payload).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.chunk().await.unwrap().is_some());
    interrupt.notify_one();
    assert!(response.bytes().await.is_err());

    // No polling here: the SQLite commit must precede the error observed by the guest.
    let disk = SqliteSliceJournal::open(&path).unwrap();
    let stored = disk.load_ops().unwrap().pop().unwrap();
    assert_eq!(stored.operation_id, op);
    assert_eq!(stored.dispatch_state, LocalOpDispatchState::FailedAmbiguous);
    assert!(!stored.unknown_spend_reported && !stored.settled);
    assert_eq!(stored.actual_micro_usd, None);
    assert_eq!(
        stored.ambiguous_reason.as_deref(),
        Some("upstream SSE stream interrupted mid-response")
    );
    let digest = Sha256::new()
        .chain_update(b"/v1/messages\0")
        .chain_update(serde_json::to_vec(&payload).unwrap())
        .finalize();
    assert_eq!(stored.request_digest_hex, Some(hex::encode(digest)));
    let held = stored.reserved_micro_usd;
    assert!(held > 1);
    let slice = disk.load_active_slices().unwrap().pop().unwrap();
    assert_eq!(slice.local_reserved_micro_usd, held);
    assert_eq!(slice.unreconciled_spent_delta(), 0);
    assert!(engine.get_unknown_spend(&ns, &op).unwrap().is_none());
    drop(disk);
    proxy.stop_capsule_listener(&capsule).await;
    drop(proxy);
    drop(quota);

    let quota = open_manager();
    let proxy = make_proxy(&quota).with_slice_manager(quota.clone());
    let addr = proxy.spawn_capsule_listener(capsule.clone()).await.unwrap();
    let mut changed = payload.clone();
    changed["max_tokens"] = 129.into();
    for (body, code) in [
        (&changed, "operation_id_payload_mismatch"),
        (&payload, "operation_id_ambiguous"),
    ] {
        let reply = post(addr, body).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::CONFLICT);
        assert_eq!(
            reply.json::<serde_json::Value>().await.unwrap()["error"]["code"],
            code
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        quota
            .settle_budget(BudgetSettlementRequest {
                namespace: ns.clone(),
                operation_id: op.clone(),
                pool_id: pool.clone(),
                capsule_id: capsule.clone(),
                actual_micro_usd: 1,
            })
            .await,
        Err(BudgetError::Conflict(_))
    ));
    quota.reconcile_pending().await.unwrap();
    assert_eq!(quota.report_pending_unknown_spends().await.unwrap(), 0);
    assert!(SqliteSliceJournal::open(&path).unwrap().load_ops().unwrap()[0].unknown_spend_reported);
    let pending = engine.list_pending_unknown_spends(&pool).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation_id, op);
    assert_eq!(pending[0].reserved_micro_usd, held);
    assert_eq!(quota.return_unused_for_pool(&ns, &pool).await.unwrap(), 0);
    let before = engine.get_budget_pool_detail(&pool).unwrap().unwrap();
    assert_eq!(before.state.held_micro_usd, lease.granted_micro_usd);
    assert_eq!(before.pending_unknown_micro_usd, held);
    let actual = held / 2;
    let output = engine
        .apply(ControlCommand::ReconcileUnknownBudgetSpend {
            req: Box::new(ReconcileUnknownBudgetSpendRequest {
                namespace: ns,
                pool_id: pool.clone(),
                operation_id: op,
                actual_micro_usd: actual,
                external_bill_ref: Some("provider-bill-pr3c".into()),
                actor: "admin".into(),
            }),
        })
        .unwrap();
    let CommandOutput::UnknownBudgetSpendReconciled {
        record,
        pool_state,
        is_replay,
    } = output
    else {
        panic!("unexpected reconciliation result: {output:?}");
    };
    assert!(!is_replay);
    assert_eq!(record.status, UnknownSpendStatus::Resolved);
    assert_eq!(record.released_micro_usd, Some(held - actual));
    assert_eq!(pool_state.spent_micro_usd, actual);
    assert_eq!(pool_state.held_micro_usd, lease.granted_micro_usd - held);
    assert!(
        engine
            .list_pending_unknown_spends(&pool)
            .unwrap()
            .is_empty()
    );
    upstream.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "host-dependent performance gate; run in release mode on a native Linux filesystem"]
async fn pr3c_quota_slice_sqlite_wal_1000_reserve_settle_perf_gate() {
    use karyon_broker::{BudgetAuthority, QuotaSliceConfig, QuotaSliceManager, SqliteSliceJournal};
    use karyon_schema::{BudgetReservationRequest, BudgetSettlementRequest, OperationId};
    use std::time::Instant;

    let mut runs = [Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..3 {
        let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
        let engine = Arc::new(
            StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
        );
        let ns = Namespace::new("perf-ns");
        let pool = BudgetPoolId::new("perf-pool");
        let node = NodeId::new("node-perf");
        let capsule = CapsuleId::new("perf-cap");
        let pricing_version = PricingCatalog::default_catalog().version;
        engine
            .apply(ControlCommand::RegisterNode {
                node_id: node.clone(),
                instance_id: "perf".into(),
            })
            .unwrap();
        engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: pool.clone(),
                    namespace: ns.clone(),
                    max_cost_micro_usd: 500_000_000,
                    pricing_version: pricing_version.clone(),
                },
            })
            .unwrap();
        let quota = QuotaSliceManager::open(
            node,
            Arc::new(ControlStateBudgetAuthority::new(engine)),
            Arc::new(SqliteSliceJournal::open(&tmp.path().join("node-journal.sqlite")).unwrap()),
            QuotaSliceConfig {
                default_slice_micro_usd: 500_000_000,
                slice_ttl_ms: 600_000,
                replenish_watermark_pct: 0,
            },
        )
        .unwrap();
        quota
            .lease_pool_slice(&ns, &pool, 500_000_000)
            .await
            .unwrap();
        let mut samples = [
            Vec::with_capacity(1000),
            Vec::with_capacity(1000),
            Vec::with_capacity(1000),
        ];
        for i in 0..1050 {
            let operation_id = if i < 50 {
                OperationId::new(format!("warm-{i}"))
            } else {
                OperationId::new(format!("op-{}", i - 50))
            };
            let start = Instant::now();
            let reserve = BudgetReservationRequest {
                namespace: ns.clone(),
                pool_id: pool.clone(),
                capsule_id: capsule.clone(),
                operation_id: operation_id.clone(),
                epoch: Epoch(1),
                pricing_version: pricing_version.clone(),
                conservative_max_micro_usd: 1_000,
            };
            quota.reserve_budget(reserve).await.unwrap();
            let middle = Instant::now();
            let settle = BudgetSettlementRequest {
                namespace: ns.clone(),
                pool_id: pool.clone(),
                capsule_id: capsule.clone(),
                operation_id,
                actual_micro_usd: 500,
            };
            quota.settle_budget(settle).await.unwrap();
            let end = Instant::now();
            if i >= 50 {
                for (column, elapsed) in
                    samples
                        .iter_mut()
                        .zip([middle - start, end - middle, end - start])
                {
                    column.push(elapsed);
                }
            }
        }
        for (run, mut column) in runs.iter_mut().zip(samples) {
            column.sort_unstable();
            run.push(column[949]);
        }
    }
    let [reserve, settle, pair] = runs.map(|mut run| {
        run.sort_unstable();
        run[1].as_secs_f64() * 1000.0
    });
    println!(
        "PR3C_SLICE_PERF reserve_p95={reserve:.3}ms settle_p95={settle:.3}ms pair_p95={pair:.3}ms"
    );
    assert!(reserve <= 2.571 && settle <= 2.510 && pair <= 3.953);
}
