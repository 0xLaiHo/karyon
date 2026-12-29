//! Task 09 Rust SDK Multi-Server Failover, Live `Last-Event-ID` SSE Resume,
//! Services HMAC Webhook, and Interactive WebSocket PTY Tests.

use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream;
use karyon_schema::{
    CapsuleId, Epoch, ForkKey, ForkOutcome, ForkRequestParams, KaryonAgentEvent, KaryonEvent,
    KaryonEventPayload, Namespace,
};
use karyon_sdk::{KaryonClient, SdkError};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Deserialize)]
struct PtyParams {
    cols: Option<u16>,
    rows: Option<u16>,
}

fn sample_event(seq: u64, text: &str) -> KaryonEvent {
    KaryonEvent {
        seq,
        namespace: Namespace::new("team-ha"),
        capsule_id: CapsuleId::new("cap_ha_1"),
        epoch: Epoch(1),
        timestamp_ms: seq as i64 * 1000,
        payload: KaryonEventPayload::Agent(KaryonAgentEvent::OutputText {
            text: text.into(),
        }),
    }
}

#[tokio::test]
async fn rust_sdk_multi_server_failover_sse_services_and_pty() {
    let srv1_healthy = Arc::new(AtomicBool::new(true));
    let srv1_hits = Arc::new(AtomicUsize::new(0));
    let srv2_hits = Arc::new(AtomicUsize::new(0));
    let srv2_last_event_id = Arc::new(std::sync::Mutex::new(String::new()));
    let srv2_captured_sig = Arc::new(std::sync::Mutex::new(String::new()));

    // --- Seed 1: emits events 1..=2 then immediately shuts down to simulate SIGKILL mid-stream ---
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown_tx = Arc::new(std::sync::Mutex::new(Some(shutdown_tx)));
    let s1_healthy = srv1_healthy.clone();
    let s1_hits = srv1_hits.clone();
    let s1_sd = shutdown_tx.clone();
    let app1 = Router::new()
        .route(
            "/v1/health",
            get({
                let h = s1_healthy.clone();
                move || {
                    let h = h.clone();
                    async move {
                        if h.load(Ordering::SeqCst) {
                            (StatusCode::OK, "ok")
                        } else {
                            (StatusCode::SERVICE_UNAVAILABLE, "down")
                        }
                    }
                }
            }),
        )
        .route(
            "/v1/capsules/{id}/fork",
            post({
                let hits = s1_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({"error": "leader stepped down"})),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/capsules/{id}/events",
            get({
                let sd = s1_sd.clone();
                move || {
                    let sd = sd.clone();
                    async move {
                        let ev1 = serde_json::to_string(&sample_event(1, "from-srv1-1")).unwrap();
                        let ev2 = serde_json::to_string(&sample_event(2, "from-srv1-2")).unwrap();
                        // Kill server 1 right after delivering event #2!
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            if let Some(tx) = sd.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                        });
                        Sse::new(stream::iter(vec![
                            Ok::<_, Infallible>(SseEvent::default().id("1").event("agent").data(ev1)),
                            Ok::<_, Infallible>(SseEvent::default().id("2").event("agent").data(ev2)),
                        ]))
                    }
                }
            }),
        );

    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind s1");
    let addr1 = l1.local_addr().expect("addr1");
    let s1_task = tokio::spawn(async move {
        let _ = axum::serve(l1, app1)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // --- Seed 2: healthy secondary replica resuming Last-Event-ID, Fork, Services, and WS PTY ---
    let s2_hits = srv2_hits.clone();
    let s2_lei = srv2_last_event_id.clone();
    let s2_sig = srv2_captured_sig.clone();
    let app2 = Router::new()
        .route("/v1/health", get(|| async { (StatusCode::OK, "ok") }))
        .route(
            "/v1/capsules/{id}/fork",
            post({
                let hits = s2_hits.clone();
                move |headers: HeaderMap, Json(body): Json<ForkRequestParams>| {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert!(headers.get("traceparent").is_some());
                        let idem = headers
                            .get("Idempotency-Key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("k")
                            .to_owned();
                        Json(ForkOutcome {
                            fork_key: ForkKey {
                                namespace: Namespace::new("team-ha"),
                                request_id: idem,
                            },
                            status: karyon_schema::ForkDecisionStatus::Committed,
                            parent_id: body.parent_id,
                            child_id: CapsuleId::new("cap_ha_child"),
                            budget_pool_id: karyon_schema::BudgetPoolId::new("pool-ha"),
                            decision_seq: 9,
                            child_lifecycle: Some(karyon_schema::CapsuleLifecycle::Ready),
                            parent_lifecycle: karyon_schema::CapsuleLifecycle::Ready,
                            ready: true,
                            error_reason: None,
                            node_timings_us: None,
                        })
                    }
                }
            }),
        )
        .route(
            "/v1/capsules/{id}/events",
            get({
                let lei_store = s2_lei.clone();
                move |headers: HeaderMap| {
                    let lei_store = lei_store.clone();
                    async move {
                        let lei = headers
                            .get("Last-Event-ID")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("0")
                            .to_owned();
                        *lei_store.lock().unwrap() = lei.clone();
                        let after: u64 = lei.parse().unwrap_or(0);
                        let mut frames = Vec::new();
                        for (seq, text) in [(3u64, "from-srv2-3"), (4u64, "from-srv2-4")] {
                            if seq > after {
                                let raw = serde_json::to_string(&sample_event(seq, text)).unwrap();
                                frames.push(Ok::<_, Infallible>(
                                    SseEvent::default()
                                        .id(seq.to_string())
                                        .event("agent")
                                        .data(raw),
                                ));
                            }
                        }
                        Sse::new(stream::iter(frames))
                    }
                }
            }),
        )
        .route(
            "/v1/services",
            post(|Json(body): Json<serde_json::Value>| async move { (StatusCode::CREATED, Json(body)) })
                .get(|| async { Json(vec![serde_json::json!({"workloadId": "svc-ha"})]) }),
        )
        .route(
            "/v1/services/{id}/events",
            post({
                let sig_store = s2_sig.clone();
                move |headers: HeaderMap, body: axum::body::Bytes| {
                    let sig_store = sig_store.clone();
                    async move {
                        let sig = headers
                            .get("X-Karyon-Signature")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        *sig_store.lock().unwrap() = sig;
                        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        (
                            StatusCode::ACCEPTED,
                            Json(serde_json::json!({
                                "accepted": true,
                                "eventId": parsed["eventId"]
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/capsules/{id}/pty",
            get(|Query(q): Query<PtyParams>, ws: WebSocketUpgrade| async move {
                let init_cols = q.cols.unwrap_or(80);
                let init_rows = q.rows.unwrap_or(24);
                ws.on_upgrade(move |mut socket| async move {
                    let _ = socket
                        .send(AxumWsMsg::Binary(
                            format!("INIT:{init_cols}x{init_rows}\n").into_bytes().into(),
                        ))
                        .await;
                    while let Some(Ok(msg)) = socket.recv().await {
                        match msg {
                            AxumWsMsg::Text(t) => {
                                let _ = socket
                                    .send(AxumWsMsg::Binary(format!("CTRL:{t}\n").into_bytes().into()))
                                    .await;
                            }
                            AxumWsMsg::Binary(b) => {
                                let mut out = b"STDIN:".to_vec();
                                out.extend_from_slice(&b);
                                let _ = socket.send(AxumWsMsg::Binary(out.into())).await;
                            }
                            AxumWsMsg::Close(_) => break,
                            _ => {}
                        }
                    }
                })
                .into_response()
            }),
        );

    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind s2");
    let addr2 = l2.local_addr().expect("addr2");
    let s2_task = tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });

    let client = KaryonClient::with_servers(
        vec![format!("http://{addr1}"), format!("http://{addr2}")],
        Some("kry_ha_token".into()),
        Namespace::new("team-ha"),
    )
    .expect("ha client")
    .with_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

    // 1. Live SSE stream starts on Seed 1 -> receives seq 1, 2 -> Seed 1 dies -> seamlessly resumes
    //    on Seed 2 with `Last-Event-ID: 2` and receives seq 3, 4!
    let mut rx = client
        .capsules()
        .stream_events_ha(&CapsuleId::new("cap_ha_1"), 0);
    let mut seqs = Vec::new();
    while seqs.len() < 4 {
        let ev = tokio::time::timeout(Duration::from_secs(4), rx.recv())
            .await
            .expect("sse recv timeout")
            .expect("sse channel open")
            .expect("sse event ok");
        seqs.push(ev.seq);
    }
    drop(rx);
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    assert_eq!(*srv2_last_event_id.lock().unwrap(), "2");

    // 2. Make Seed 1 unhealthy -> probe_healthy_seed selects Seed 2, and idempotent Fork fails over.
    srv1_healthy.store(false, Ordering::SeqCst);
    let healthy = client.probe_healthy_seed().await.expect("probe healthy");
    assert_eq!(healthy, format!("http://{addr2}"));

    // Also test direct 503 failover from a fresh client starting on a 503 Seed 1.
    let s3_503 = Router::new().route(
        "/v1/capsules/{id}/fork",
        post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "transient 503") }),
    );
    let l3 = TcpListener::bind("127.0.0.1:0").await.expect("bind s3");
    let addr3 = l3.local_addr().expect("addr3");
    let s3_task = tokio::spawn(async move {
        let _ = axum::serve(l3, s3_503).await;
    });

    let failover_client = KaryonClient::with_servers(
        vec![format!("http://{addr3}"), format!("http://{addr2}")],
        Some("kry_ha_token".into()),
        Namespace::new("team-ha"),
    )
    .expect("failover client")
    .with_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    let forked = failover_client
        .capsules()
        .fork_with_key(
            &CapsuleId::new("cap_ha_1"),
            "idem-ha-1",
            &ForkRequestParams {
                parent_id: CapsuleId::new("cap_ha_1"),
                timeout_ms: 5000,
                label: Some("ha-branch".into()),
            },
        )
        .await
        .expect("idempotent fork must failover across 503 to Seed 2");
    assert_eq!(forked.child_id.0, "cap_ha_child");
    assert_eq!(srv2_hits.load(Ordering::SeqCst), 1);

    // 3. Services API + HMAC-SHA256 webhook signature.
    let svc = failover_client
        .services()
        .create(&serde_json::json!({ "workloadId": "svc-ha" }))
        .await
        .expect("create service");
    assert_eq!(svc["workloadId"], "svc-ha");
    let wh = failover_client
        .services()
        .ingest_webhook(
            "svc-ha",
            "whsec-contract-test",
            "evt-1",
            &serde_json::json!({"alert": {"service": "db"}}),
        )
        .await
        .expect("ingest webhook");
    assert_eq!(wh["accepted"], true);
    let sig = srv2_captured_sig.lock().unwrap().clone();
    assert!(sig.starts_with("sha256=") && sig.len() == 7 + 64, "bad sig: {sig}");

    // 4. Interactive WebSocket PTY with failover + resize + stdin/stdout.
    let mut pty = failover_client
        .capsules()
        .open_pty(&CapsuleId::new("cap_ha_1"), &["/bin/sh"], 100, 30)
        .await
        .expect("open PTY over WS with failover");
    let init = pty.read().await.expect("init").expect("bytes");
    assert_eq!(String::from_utf8_lossy(&init), "INIT:100x30\n");
    pty.resize(132, 42).await.expect("resize");
    let ctrl = pty.read().await.expect("ctrl").expect("bytes");
    assert!(String::from_utf8_lossy(&ctrl).contains("\"cols\":132"));
    pty.write(b"hello-pty").await.expect("write");
    let echoed = pty.read().await.expect("echo").expect("bytes");
    assert_eq!(String::from_utf8_lossy(&echoed), "STDIN:hello-pty");
    pty.close().await.expect("close");

    s1_task.abort();
    s2_task.abort();
    s3_task.abort();
}

async fn election_seed(servers: &mut tokio::task::JoinSet<()>, app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    servers.spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn election_retries_single_seed_get_and_multi_seed_keyed_post() {
    let mut servers = tokio::task::JoinSet::new();
    let fixture = &contract_fixtures()["namespaceReplay"];
    for seed_count in [1, 2] {
        let mut seeds = Vec::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        for seed in 0..seed_count {
            let hits = attempts.clone();
            let replay = fixture.clone();
            let app = Router::new().fallback(
                move |method: axum::http::Method, headers: HeaderMap, body: bytes::Bytes| {
                    let n = hits.fetch_add(1, Ordering::SeqCst);
                    let replay = replay.clone();
                    async move {
                        assert_eq!(n % seed_count, seed);
                        if seed_count == 2 {
                            assert_eq!(method, "POST");
                            assert_eq!(headers["idempotency-key"], "fork-idem-1");
                            assert_eq!(
                                serde_json::from_slice::<Value>(&body).unwrap(),
                                replay["requestBody"]
                            );
                        } else {
                            assert_eq!(method, "GET");
                        }
                        if n < 2 * seed_count {
                            return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")])
                                .into_response();
                        }
                        Json(replay["responseBody"].clone()).into_response()
                    }
                },
            );
            seeds.push(election_seed(&mut servers, app).await);
        }
        let client = KaryonClient::with_servers(seeds, None, Namespace::new("team-sdk")).unwrap();
        let start = tokio::time::Instant::now();
        if seed_count == 1 {
            assert_eq!(client.openapi().await.unwrap(), fixture["responseBody"]);
        } else {
            let params: ForkRequestParams =
                serde_json::from_value(fixture["requestBody"].clone()).unwrap();
            let outcome = client
                .capsules()
                .fork_with_key(&params.parent_id, "fork-idem-1", &params)
                .await
                .unwrap();
            assert_eq!(outcome.child_id.0, "cap_child_1");
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2 * seed_count + 1);
        assert!(start.elapsed() >= Duration::from_secs(1));
    }
}

#[tokio::test]
async fn election_transport_loss_and_transient_gateways_back_off_on_one_seed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let server = tokio::spawn(async move {
        // Close the first connection before sending a response.
        drop(listener.accept().await.unwrap());
        let app = Router::new().fallback(move || {
            let n = count.fetch_add(1, Ordering::SeqCst);
            async move {
                match n {
                    0 => (StatusCode::BAD_GATEWAY, "down"),
                    1 => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
                    _ => (StatusCode::OK, "ok"),
                }
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    let client = KaryonClient::new(url, None, Namespace::new("team-sdk")).unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(client.health().await.unwrap(), "ok");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    // Lower bound for 50 + 100 + 200ms with -25% jitter.
    assert!(start.elapsed() >= Duration::from_millis(262));
    server.abort();
}

#[tokio::test]
async fn election_first_sweep_is_immediate_and_unsafe_writes_are_never_replayed() {
    let mut servers = tokio::task::JoinSet::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let down = election_seed(
        &mut servers,
        Router::new().fallback(move || {
            count.fetch_add(1, Ordering::SeqCst);
            async { (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")]) }
        }),
    )
    .await;
    let healthy = election_seed(&mut servers, Router::new().fallback(|| async { "ok" })).await;
    let client = KaryonClient::with_servers(
        vec![down, healthy.clone()],
        None,
        Namespace::new("team-sdk"),
    )
    .unwrap()
    .with_failover_budget(Duration::from_millis(200));
    let err = client
        .capsules()
        .run_turn(&CapsuleId::new("once"), "hello", None)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(503));
    let err = client.services().delete("once").await.unwrap_err();
    assert_eq!(err.status_code(), Some(503));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    // The first seed's 500ms capped hint would exhaust the entire budget.
    assert_eq!(client.health().await.unwrap(), "ok");
    assert_eq!(client.base_url(), healthy);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn election_stops_on_permanent_errors_and_exhaustion_keeps_the_last_status() {
    let mut servers = tokio::task::JoinSet::new();
    for status in [400, 401, 402, 403, 404, 409, 422, 500, 503] {
        let attempts = Arc::new(AtomicUsize::new(0));
        let hits = attempts.clone();
        let url = election_seed(
            &mut servers,
            Router::new().fallback(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async move {
                    (
                        StatusCode::from_u16(status).unwrap(),
                        [("retry-after", "1")],
                        "last",
                    )
                }
            }),
        )
        .await;
        let seeds = if status == 503 {
            vec![url]
        } else {
            vec![url.clone(), url]
        };
        let client = KaryonClient::with_servers(seeds, None, Namespace::new("team-sdk"))
            .unwrap()
            .with_failover_budget(Duration::from_millis(150));
        let start = tokio::time::Instant::now();
        let err = client.health().await.unwrap_err();
        assert!(
            matches!(err, SdkError::Api { status: code, message } if code == status && message == "last")
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        if status == 503 {
            assert!(start.elapsed() >= Duration::from_millis(150));
        }
    }
}

fn contract_fixtures() -> Value {
    serde_json::from_str(include_str!("../../fixtures/contract_fixtures.json")).unwrap()
}

fn assert_openapi_contract(spec: &Value, fixture: &Value) {
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let paths = spec["paths"].as_object().unwrap();
    for (path, methods) in fixture["openapiRequiredEndpoints"].as_object().unwrap() {
        for method in methods.as_array().unwrap() {
            let method = method.as_str().unwrap();
            assert!(paths[path].get(method).is_some(), "missing {method} {path}");
        }
    }
    for name in fixture["openapiRequiredSchemas"].as_array().unwrap() {
        assert!(
            schemas.contains_key(name.as_str().unwrap()),
            "missing {name}"
        );
    }
    let mut pending = vec![spec];
    while let Some(node) = pending.pop() {
        match node {
            Value::Object(fields) => {
                if let Some(reference) = fields.get("$ref").and_then(Value::as_str) {
                    let pointer = reference.strip_prefix('#').expect("local reference");
                    assert!(spec.pointer(pointer).is_some(), "unresolved {reference}");
                }
                pending.extend(fields.values());
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
}

#[test]
fn openapi_spec_covers_all_sdk_contract_endpoints_and_resolves_refs() {
    let spec = serde_json::from_str(&karyon_schema::export_openapi_json()).unwrap();
    assert_openapi_contract(&spec, &contract_fixtures());
}

fn pem_certificate(der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for (index, chunk) in der.chunks(3).enumerate() {
        let bits = u32::from_be_bytes([
            0,
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            pem.push(if i <= chunk.len() {
                char::from(ALPHABET[((bits >> shift) & 63) as usize])
            } else {
                '='
            });
        }
        if index % 16 == 15 {
            pem.push('\n');
        }
    }
    pem.push_str("\n-----END CERTIFICATE-----\n");
    pem
}

async fn archive_response(
    State(fixture): State<Arc<Value>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    use axum::body::{Body, Bytes};
    if id == "large" {
        let chunk = Bytes::from(vec![0x5a; 64 * 1024]);
        let mut hasher = Sha256::new();
        for _ in 0..64 {
            hasher.update(&chunk);
        }
        let chunks = (0..64).map(move |_| Ok::<_, Infallible>(chunk.clone()));
        return (
            [("X-Karyon-Sha256", hex::encode(hasher.finalize()))],
            Body::from_stream(stream::iter(chunks)),
        )
            .into_response();
    }

    let expected = fixture["snapshotUploadResponse"]["sha256"]
        .as_str()
        .unwrap();
    let sample = fixture["sampleSnapshotUtf8"].as_str().unwrap().to_owned();
    match id.as_str() {
        "interrupted" => {
            let chunks = [Ok(Bytes::from(sample)), Err(std::io::Error::other("lost stream"))];
            (
                [("X-Karyon-Sha256", expected)],
                Body::from_stream(stream::iter(chunks)),
            ).into_response()
        }
        "missing" => sample.into_response(),
        "invalid" => ([("X-Karyon-Sha256", "bad-header")], sample).into_response(),
        "tampered" => ([("X-Karyon-Sha256", expected)], "tampered").into_response(),
        _ if fixture["snapshotUploadResponse"]["snapshotId"] == id
            || fixture["retryJobId"] == id =>
        {
            (
                [(
                    fixture["snapshotChecksumHeader"].as_str().unwrap(),
                    expected.to_ascii_uppercase(),
                )],
                sample,
            )
                .into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

type RecoveryFixture = State<Arc<Value>>;

fn recovery_test_router(fixture: &Value) -> Router {
    Router::new()
        .route("/v1/openapi.json", get(|| async {
            Json(serde_json::from_str::<Value>(&karyon_schema::export_openapi_json()).unwrap())
        }))
        .route("/v1/nodes/{id}/recovery", get(|State(f): RecoveryFixture, Path(id): Path<String>| async move {
            assert_eq!(f["escapedNodeId"], id);
            Json(f["nodeRecovery"].clone())
        }))
        .route("/v1/nodes/{id}/disk-loss", post(|State(f): RecoveryFixture, Path(id): Path<String>, Json(body): Json<Value>| async move {
            assert_eq!(f["escapedNodeId"], id);
            assert_eq!(f["diskLossDeclaration"], body);
            Json(f["diskLossReceipt"].clone())
        }))
        .route("/v1/capsules/{id}/recovery", get(|State(f): RecoveryFixture, Path(id): Path<String>| async move {
            assert_eq!(f["capsuleId"], id);
            Json(f["capsuleRecovery"].clone())
        }))
        .route("/v1/capsules/{id}/snapshots", post(|State(f): RecoveryFixture, Path(id): Path<String>| async move {
            assert_eq!(f["capsuleId"], id);
            Json(f["snapshotUploadResponse"].clone())
        }))
        .route("/v1/snapshots/{id}", get(archive_response))
        .route("/v1/jobs/{id}/archive/snapshot", get(archive_response))
        .route("/v1/jobs/{id}/retry", post(|State(f): RecoveryFixture, Path(id): Path<String>, Json(body): Json<Value>| async move {
            assert_eq!(f["retryJobId"], id);
            assert!(body == json!({}) || body == json!({ "parentCapsuleId": f["replacementParentId"] }));
            let mut record = f["retryJobResponse"].clone();
            record["execution"]["parentCapsuleId"] = body["parentCapsuleId"].clone();
            Json(record)
        }))
        .route("/v1/capsules/{id}/pty", get(|ws: WebSocketUpgrade| async move {
            ws.on_upgrade(|mut socket| async move {
                while let Some(Ok(msg @ (AxumWsMsg::Binary(_) | AxumWsMsg::Text(_)))) = socket.recv().await {
                    if socket.send(msg).await.is_err() {
                        break;
                    }
                }
            })
        }))
        .with_state(Arc::new(fixture.clone()))
}

#[tokio::test]
async fn rust_sdk_recovery_streaming_sha256_failover_and_custom_ca_tls() {
    let contract = contract_fixtures();
    let fixture = &contract["recoveryAndSnapshots"];
    let capsule = CapsuleId::new(fixture["capsuleId"].as_str().unwrap());
    let job = fixture["retryJobId"].as_str().unwrap();
    let node = fixture["escapedNodeId"].as_str().unwrap();
    let bundle = karyon_control::MtlsClusterBundle::generate_for_local_cluster().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https = format!("https://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(karyon_control::serve_router_with_tls(
        listener,
        recovery_test_router(fixture),
        bundle.build_https_server_config().unwrap(),
    ));

    let untrusted = KaryonClient::new(&https, None, Namespace::new("team-sdk"))
        .unwrap()
        .with_failover_budget(Duration::from_millis(150));
    assert!(matches!(untrusted.openapi().await, Err(SdkError::Transport(err)) if err.is_connect()));
    assert!(
        matches!(untrusted.capsules().open_pty(&capsule, &[], 80, 24).await,
        Err(SdkError::Api { message, .. }) if message.to_lowercase().contains("certificate"))
    );

    let first_seed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable = format!("http://{}", first_seed.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let down = tokio::spawn(async move {
        let router = Router::new().fallback(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            async { StatusCode::SERVICE_UNAVAILABLE }
        });
        axum::serve(first_seed, router).await.unwrap();
    });
    let fresh_client = || {
        KaryonClient::with_servers(
            vec![unavailable.clone(), https.clone()],
            None,
            Namespace::new("team-sdk"),
        )
        .unwrap()
    };
    let trusted = || {
        fresh_client()
            .with_cluster_ca_der(&bundle.ca_cert_der)
            .unwrap()
    };
    let declaration = &fixture["diskLossDeclaration"];
    let receipt = trusted()
        .nodes()
        .confirm_disk_loss(
            node,
            declaration["expectedEpoch"].as_u64().unwrap(),
            declaration["reason"].as_str().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(receipt).unwrap(),
        fixture["diskLossReceipt"]
    );
    let node_status = trusted().nodes().recovery(node).await.unwrap();
    assert_eq!(
        serde_json::to_value(node_status).unwrap(),
        fixture["nodeRecovery"]
    );
    let recovery = trusted().capsules().recovery(&capsule).await.unwrap();
    assert_eq!(
        serde_json::to_value(recovery).unwrap(),
        fixture["capsuleRecovery"]
    );
    let snapshot = trusted().capsules().snapshot(&capsule).await.unwrap();
    assert_eq!(
        serde_json::to_value(&snapshot).unwrap(),
        fixture["snapshotUploadResponse"]
    );
    let replacement = CapsuleId::new(fixture["replacementParentId"].as_str().unwrap());
    for parent in [Some(&replacement), None] {
        let retried = trusted().jobs().retry_lost(job, parent).await.unwrap();
        assert_eq!(
            retried.job_id,
            fixture["retryJobResponse"]["jobId"].as_str().unwrap()
        );
        assert_eq!(retried.execution.retry_of.as_deref(), Some(job));
        assert_eq!(retried.execution.parent_capsule_id.as_ref(), parent);
    }

    let sample = fixture["sampleSnapshotUtf8"].as_str().unwrap().as_bytes();
    let mut data = Vec::new();
    let receipt = trusted()
        .snapshots()
        .download_to_writer(&snapshot.snapshot_id, &mut data)
        .await
        .unwrap();
    assert_eq!(&data[..], sample);
    assert_eq!(receipt.sha256, snapshot.sha256);
    assert_eq!(receipt.bytes, sample.len() as u64);
    data.clear();
    let job_archive = trusted()
        .jobs()
        .download_snapshot_to_writer(job, &mut data)
        .await
        .unwrap();
    assert_eq!(job_archive, receipt);
    assert_eq!(&data[..], sample);
    assert_eq!(hits.load(Ordering::Relaxed), 8);

    let pem = pem_certificate(&bundle.ca_cert_der);
    let other = karyon_control::MtlsClusterBundle::generate_for_local_cluster().unwrap();
    let multi_pem = pem_certificate(&other.ca_cert_der) + &pem;
    let client = fresh_client()
        .with_cluster_ca_pem(multi_pem.as_bytes())
        .unwrap();
    assert_openapi_contract(&client.openapi().await.unwrap(), &contract);
    assert_eq!(client.base_url(), https);
    for invalid in [
        b"".as_slice(),
        b"bad DER",
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----",
    ] {
        assert!(matches!(
            fresh_client().with_cluster_ca_pem(invalid),
            Err(SdkError::Tls(_))
        ));
    }
    let temp = tempfile::tempdir().unwrap();
    let ca_path = temp.path().join("ca.cert.der");
    std::fs::write(&ca_path, &bundle.ca_cert_der).unwrap();
    assert_openapi_contract(
        &fresh_client()
            .with_cluster_ca_file(&ca_path)
            .unwrap()
            .openapi()
            .await
            .unwrap(),
        &contract,
    );

    let path = temp.path().join("snapshot.tar.gz");
    let large = client
        .snapshots()
        .download_to_file("large", &path)
        .await
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 4 * 1024 * 1024);
    assert!(bytes.iter().all(|b| *b == 0x5a));
    assert_eq!(large.bytes, bytes.len() as u64);
    assert_eq!(large.sha256, hex::encode(Sha256::digest(bytes)));
    let job_stream = client
        .jobs()
        .download_snapshot_to_writer("large", &mut tokio::io::sink())
        .await
        .unwrap();
    assert_eq!(job_stream, large);
    assert_eq!(
        client
            .jobs()
            .download_snapshot_to_file(job, &path)
            .await
            .unwrap(),
        receipt
    );
    for id in ["missing", "invalid"] {
        data.clear();
        let error = client
            .snapshots()
            .download_to_writer(id, &mut data)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            SdkError::InvalidSnapshotChecksumHeader { .. }
        ));
        assert!(data.is_empty());
    }
    let bad_path = temp.path().join("tampered.tar.gz");
    let error = client
        .jobs()
        .download_snapshot_to_file("tampered", &bad_path)
        .await
        .unwrap_err();
    assert!(matches!(error, SdkError::SnapshotChecksumMismatch { .. }));
    assert!(!bad_path.exists());
    assert!(
        client
            .clone()
            .with_failover_budget(Duration::from_millis(150))
            .snapshots()
            .download_to_file("interrupted", &bad_path)
            .await
            .is_err()
    );
    assert!(!bad_path.exists());
    assert!(
        client
            .snapshots()
            .download_to_file("tampered", &path)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), sample);
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 2);

    let mut pty = fresh_client()
        .with_cluster_ca_pem(pem.as_bytes())
        .unwrap()
        .capsules()
        .open_pty(&capsule, &["/bin/sh"], 80, 24)
        .await
        .unwrap();
    pty.write(b"tls-echo").await.unwrap();
    assert_eq!(pty.read().await.unwrap().unwrap(), b"tls-echo");
    pty.resize(120, 40).await.unwrap();
    let resize: Value = serde_json::from_slice(&pty.read().await.unwrap().unwrap()).unwrap();
    assert_eq!(resize, json!({ "type": "resize", "cols": 120, "rows": 40 }));
    pty.close().await.unwrap();
    down.abort();
    server.abort();
}
