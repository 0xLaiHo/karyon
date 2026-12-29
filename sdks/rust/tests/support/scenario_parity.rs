//! Exercise the shared wire examples and the production Control/Node handlers separately.
use super::start_real_cluster;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        Query,
        ws::{Message, WebSocketUpgrade},
    },
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
};
use karyon_broker::CapsuleTokenSigner;
use karyon_schema::{ApprovalStatus, AuditEventKind};
use karyon_sdk::{
    ApprovalEvent, BudgetPoolSpec, CapabilityGrant, CapsuleId, CapsuleRecord, CapsuleSpec,
    ForkManyRequestParams, JobSubmission, KaryonClient, Namespace,
};
use serde_json::{Value, from_value, json, to_value};
use std::{collections::HashMap, sync::LazyLock, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

static FIXTURE: LazyLock<Value> = LazyLock::new(|| {
    let mut json: Value =
        serde_json::from_str(include_str!("../../../fixtures/contract_fixtures.json")).unwrap();
    json["scenarioParity"].take()
});

async fn seed(tasks: &mut JoinSet<()>, router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tasks.spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

// Match the complete outgoing HTTP request before serving the golden response.
async fn replay(method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let f = &*FIXTURE;
    let example = [
        &f["forkMany"],
        &f["approvalEvents"]["deny"],
        &f["grants"],
        &f["grants"]["revoke"],
        &f["budgetPools"],
        &f["budgetPools"]["get"],
        &f["audit"],
        &f["matrixJob"],
    ]
    .into_iter()
    .find(|entry| entry["method"] == method.as_str() && entry["path"] == uri.to_string())
    .unwrap_or_else(|| panic!("unexpected request: {method} {uri}"));
    if let Some(key) = example["idempotencyKey"].as_str() {
        assert_eq!(headers["idempotency-key"], key);
    }
    if let Some(expected) = example.get("requestBody") {
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), *expected);
    } else {
        assert!(body.is_empty());
    }
    if example["responseBody"].is_null() {
        let code = example["responseStatus"].as_u64().unwrap();
        StatusCode::from_u16(code.try_into().unwrap())
            .unwrap()
            .into_response()
    } else {
        Json(example["responseBody"].clone()).into_response()
    }
}

#[tokio::test]
async fn shared_http_examples_and_keyed_failover() {
    let mut tasks = JoinSet::new();
    let unavailable = Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE });
    let first = seed(&mut tasks, unavailable).await;
    let second = seed(&mut tasks, Router::new().fallback(replay)).await;
    let api =
        KaryonClient::with_servers(vec![first, second], None, Namespace::new("team-sdk")).unwrap();

    // An unkeyed decision must not reach the healthy seed after an ambiguous failure.
    let approvals = api.approvals();
    let denied = &FIXTURE["approvalEvents"]["deny"]["responseBody"];
    let id = denied["approvalId"].as_str().unwrap();
    assert_eq!(
        approvals.deny(id).await.unwrap_err().status_code(),
        Some(503)
    );

    let fork = &FIXTURE["forkMany"];
    let params: ForkManyRequestParams = from_value(fork["requestBody"].clone()).unwrap();
    let capsules = api.capsules();
    let outcome = capsules
        .fork_many_with_key(
            &params.parent_id,
            fork["idempotencyKey"].as_str().unwrap(),
            &params,
        )
        .await
        .unwrap();
    assert_eq!(to_value(&outcome).unwrap(), fork["responseBody"]);
    let records: Vec<CapsuleRecord> = from_value(fork["capsuleRecords"].clone()).unwrap();
    assert_eq!(records.len(), params.count as usize);
    assert_eq!(outcome.children.len(), records.len());
    for (index, (record, child)) in records.iter().zip(&outcome.children).enumerate() {
        assert_eq!(record.capsule_id, child.child_id);
        assert_eq!(record.parent_id.as_ref(), Some(&params.parent_id));
        assert_eq!(record.branch_label, Some(format!("exp-{index}")));
    }

    assert_eq!(
        to_value(approvals.deny(id).await.unwrap()).unwrap(),
        *denied
    );
    let grant: CapabilityGrant = from_value(FIXTURE["grants"]["requestBody"].clone()).unwrap();
    capsules
        .issue_grant(&grant.capsule_id, &grant)
        .await
        .unwrap();
    let revoked = capsules
        .revoke_grant(&grant.capsule_id, &grant.grant_id)
        .await
        .unwrap();
    assert_eq!(revoked, FIXTURE["grants"]["revoke"]["responseBody"]);
    let spec: BudgetPoolSpec = from_value(FIXTURE["budgetPools"]["requestBody"].clone()).unwrap();
    let pool = api.budget_pools().create(&spec).await.unwrap();
    assert_eq!(
        to_value(&pool).unwrap(),
        FIXTURE["budgetPools"]["responseBody"]
    );
    assert_eq!(api.budget_pools().get(&spec.pool_id.0).await.unwrap(), pool);

    let mut page = api.audit().list(Some(0), Some(200)).await.unwrap();
    assert_eq!(to_value(&page).unwrap(), FIXTURE["audit"]["responseBody"]);
    page.verify().unwrap();
    assert_eq!(
        page.head_hash.as_ref(),
        Some(&page.events.last().unwrap().entry_hash)
    );
    page.events[1].actor.push('!');
    assert!(page.chain_valid && page.verify().is_err());

    let job = &FIXTURE["matrixJob"];
    let input: JobSubmission = from_value(job["requestBody"].clone()).unwrap();
    let record = api
        .jobs()
        .submit_matrix_with_key(&input, job["idempotencyKey"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        to_value(&record.verifications).unwrap(),
        job["responseBody"]["verifications"]
    );
    let best = &record.verifications[record.winning_candidate_index.unwrap()];
    assert_eq!(best.label, input.candidate_turns[1].label);
    assert_eq!(best.score, Some(0.95));
    assert_eq!(best.metrics["coverage"], 0.96);
    assert_eq!(best.spent_micro_usd, 3750);
}

#[tokio::test]
async fn audit_verifies_across_pages_and_archive_boundaries() {
    let fixture = &FIXTURE["audit"]["responseBody"];
    let mut tasks = JoinSet::new();
    for (archived, tampered) in [(false, false), (true, false), (false, true)] {
        let router = Router::new().route(
            "/v1/audit",
            get(move |Query(q): Query<HashMap<String, String>>| async move {
                assert_eq!(q["verify"], "false");
                assert_eq!(q["limit"], "1000");
                let mut cursor = q["after_seq"].parse::<usize>().unwrap();
                let rows = &fixture["events"];
                let checkpoint = archived.then(|| {
                    json!({
                        "archivedThroughSeq": 1,
                        "checkpointHash": rows[0]["entryHash"],
                        "archivedAtMs": rows[0]["timestampMs"],
                    })
                });
                if archived {
                    cursor = cursor.max(1);
                }
                // Short pages force the SDK to continue until an empty response.
                let mut events: Vec<_> = rows.get(cursor).cloned().into_iter().collect();
                if tampered && cursor == 1 {
                    events[0]["prevHash"] = rows[0]["prevHash"].clone();
                }
                Json(
                    json!({"events": events, "checkpoint": checkpoint, "chainValid": true,
                        "headHash": null, "chainError": null}),
                )
            }),
        );
        let url = seed(&mut tasks, router).await;
        let api = KaryonClient::new(url, None, Namespace::new("team-sdk")).unwrap();
        let result = timeout(Duration::from_secs(5), api.audit().verify())
            .await
            .unwrap();
        if tampered {
            assert!(result.unwrap_err().to_string().contains("prev_hash"));
        } else {
            assert_eq!(result.unwrap(), fixture["headHash"]);
        }
    }
}

#[tokio::test]
async fn approval_stream_resumes_on_another_seed() {
    let sample = &FIXTURE["approvalEvents"];
    let (first, second) = sample["rawStream"]
        .as_str()
        .unwrap()
        .split_once("\n\n")
        .unwrap();
    let mut tasks = JoinSet::new();
    let mut urls = Vec::new();
    for (cursor, data) in [(0, first), (1, second)] {
        let router = Router::new().route(
            "/v1/approvals/events",
            get(move |uri: Uri, headers: HeaderMap| async move {
                assert_eq!(uri.to_string(), sample["path"]);
                assert_eq!(headers["last-event-id"], cursor.to_string());
                (
                    [("content-type", "text/event-stream")],
                    format!("{data}\n\n"),
                )
            }),
        );
        urls.push(seed(&mut tasks, router).await);
    }
    let api = KaryonClient::with_servers(urls, None, Namespace::new("team-sdk")).unwrap();
    let mut events = api.approvals().stream_events_live(0);
    for (seq, kind) in [(1, "approvalParked"), (2, "approvalApproved")] {
        let event = timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((event.seq, event.kind.as_str()), (seq, kind));
        assert_eq!(event.approval_id, "approval_1");
    }
}

#[tokio::test]
async fn port_forward_retries_handshake_and_preserves_binary_payload() {
    let sample = &FIXTURE["portForward"];
    let mut tasks = JoinSet::new();
    let first = seed(
        &mut tasks,
        Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    )
    .await;
    let echo = Router::new().route(
        "/v1/capsules/{id}/port-forward",
        get(
            move |uri: Uri, headers: HeaderMap, ws: WebSocketUpgrade| async move {
                assert_eq!(uri.to_string(), sample["path"]);
                assert_eq!(headers["authorization"], "Bearer test-key");
                assert_eq!(headers["x-karyon-namespace"], "team-sdk");
                ws.on_upgrade(|mut socket| async move {
                    let Message::Binary(bytes) = socket.recv().await.unwrap().unwrap() else {
                        panic!("expected a raw binary frame");
                    };
                    socket.send(Message::Binary(bytes)).await.unwrap();
                    let _ = socket.recv().await;
                })
            },
        ),
    );
    let second = seed(&mut tasks, echo).await;
    let api = KaryonClient::with_servers(
        vec![first, second],
        Some("test-key".into()),
        Namespace::new("team-sdk"),
    )
    .unwrap();
    let payload: Vec<u8> = from_value(sample["payloadBytes"].clone()).unwrap();
    let mut session = api
        .capsules()
        .open_port_forward(&CapsuleId::new("cap_child_1"), 8080)
        .await
        .unwrap();
    session.write(&payload).await.unwrap();
    let echoed = timeout(Duration::from_secs(5), session.read())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_control_round_trips_lineage_governance_and_matrix_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let (server, _node) = start_real_cluster(dir.path(), CapsuleTokenSigner::generate(), 16).await;
    let ns = Namespace::new("team-sdk");
    let (token, _) = server
        .control
        .api_keys()
        .create_key(ns.clone(), "sdk-parity", true, None)
        .unwrap();
    let api = KaryonClient::new(
        format!("http://{}", server.http_addr),
        Some(token),
        ns.clone(),
    )
    .unwrap();
    let spec: BudgetPoolSpec = from_value(FIXTURE["budgetPools"]["requestBody"].clone()).unwrap();
    let pool = api.budget_pools().create(&spec).await.unwrap();
    assert_eq!(api.budget_pools().get(&spec.pool_id.0).await.unwrap(), pool);

    let capsules = api.capsules();
    let mut parent = CapsuleSpec::minimal_for_test("karyon/e2e-app:1");
    parent.namespace = ns;
    parent.budget_pool_id = Some(pool.pool_id);
    let parent_id = capsules.spawn(&parent).await.unwrap().record.capsule_id;
    let mut params: ForkManyRequestParams =
        from_value(FIXTURE["forkMany"]["requestBody"].clone()).unwrap();
    params.parent_id = parent_id.clone();
    let outcome = capsules
        .fork_many_with_key(&parent_id, "live-many", &params)
        .await
        .unwrap();
    let replay = capsules
        .fork_many_with_key(&parent_id, "live-many", &params)
        .await
        .unwrap();
    assert_eq!(replay.children, outcome.children);
    let records = capsules.list().await.unwrap();
    assert_eq!(records.len(), 3);
    for (i, child) in outcome.children.iter().enumerate() {
        let row = records
            .iter()
            .find(|r| r.capsule_id == child.child_id)
            .unwrap();
        assert_eq!(row.parent_id.as_ref(), Some(&parent_id));
        assert_eq!(row.branch_label, Some(format!("exp-{i}")));
    }

    let mut grant: CapabilityGrant = from_value(FIXTURE["grants"]["requestBody"].clone()).unwrap();
    let id = &outcome.children[0].child_id;
    grant.capsule_id = id.clone();
    capsules.issue_grant(id, &grant).await.unwrap();
    let engine = server.control.engine();
    assert_eq!(
        engine.list_active_grants(id).unwrap(),
        std::slice::from_ref(&grant)
    );
    assert_eq!(
        capsules.revoke_grant(id, &grant.grant_id).await.unwrap(),
        Value::Null
    );
    assert!(engine.list_active_grants(id).unwrap().is_empty());

    let approvals = api.approvals();
    let mut stream = approvals.stream_events_live(0);
    let pending = approvals
        .park(id, &grant.capability_id, &grant.scope, None)
        .await
        .unwrap();
    assert_eq!(approvals.list(None).await.unwrap()[0].request, pending);
    let denied = approvals.deny(&pending.approval_id).await.unwrap();
    assert_eq!(denied.status, ApprovalStatus::Denied);
    let next = approvals
        .park(id, &grant.capability_id, &grant.scope, None)
        .await
        .unwrap();
    let approved = approvals.approve(&next.approval_id).await.unwrap();
    assert_eq!(approved.capsule_id, *id);
    assert_eq!(approved.scope, grant.scope);
    let replay = approvals.events_since(0).await.unwrap();
    assert_eq!(replay.len(), 4);
    assert_eq!(replay[0].kind, "approvalParked");
    assert_eq!(replay[1].kind, "approvalDenied");
    assert_eq!(replay[2].kind, "approvalParked");
    assert_eq!(replay[3].kind, "approvalApproved");
    assert_eq!(replay[3].detail["grantId"], approved.grant_id);
    assert_eq!(
        approvals.events_since(replay[0].seq).await.unwrap(),
        replay[1..]
    );
    for event in replay {
        let live: ApprovalEvent = timeout(Duration::from_secs(5), stream.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(live, event);
    }

    let page = api.audit().list(Some(0), Some(200)).await.unwrap();
    assert!(
        page.events.iter().any(
            |e| e.kind == AuditEventKind::GrantRevoked && e.detail["grantId"] == grant.grant_id
        )
    );
    page.verify().unwrap();
    assert_eq!(api.audit().verify().await.unwrap(), page.head_hash.unwrap());

    let submission: JobSubmission =
        from_value(FIXTURE["matrixJob"]["requestBody"].clone()).unwrap();
    let job = api
        .jobs()
        .submit_matrix_with_key(&submission, "live-matrix")
        .await
        .unwrap();
    let record = api.jobs().get(&job.job_id).await.unwrap();
    assert_eq!(record.execution.submission.as_deref(), Some(&submission));
}
