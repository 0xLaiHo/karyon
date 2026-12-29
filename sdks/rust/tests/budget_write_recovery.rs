use axum::{Json, Router, extract::Path, http::StatusCode, routing::post};
use karyon_schema::{BudgetPoolId, BudgetPoolSpec, CapsuleId, Namespace};
use karyon_sdk::{KaryonClient, SdkError};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[tokio::test]
async fn lost_pool_ack_is_reconciled_without_blind_replay() {
    let posts = Arc::new(AtomicUsize::new(0));
    let count = posts.clone();
    let app = Router::new()
        .route(
            "/v1/budget-pools",
            post(move |Json(spec): Json<BudgetPoolSpec>| {
                count.fetch_add(1, Ordering::SeqCst);
                async move {
                    if spec.pool_id.0 == "late/ack?#" {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    (
                        StatusCode::GATEWAY_TIMEOUT,
                        Json(json!({
                            "error":"lost ack", "code":"write_outcome_unknown",
                            "safeToRetry":false, "poolId":spec.pool_id
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/budget-pools/{id}",
            axum::routing::get(|Path(id): Path<String>| async move {
                if id == "absent" {
                    return (StatusCode::NOT_FOUND, Json(json!({"error":"not found"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "poolId":id, "namespace":if id=="foreign" {"other"} else {"default"},
                        "maxCostMicroUsd":123, "pricingVersion":"v1",
                        "spentMicroUsd":10, "heldMicroUsd":5
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let client = KaryonClient::with_timeout(
        url,
        None,
        Namespace::new("default"),
        Duration::from_millis(500),
    )
    .unwrap();
    let mut spec = BudgetPoolSpec {
        pool_id: BudgetPoolId::new("late/ack?#"),
        namespace: Namespace::new("default"),
        max_cost_micro_usd: 123,
        pricing_version: "v1".into(),
    };
    let recovered = client.budgets().create_pool(&spec).await.unwrap();
    assert_eq!(
        (recovered.spent_micro_usd, recovered.held_micro_usd),
        (10, 5)
    );
    for id in ["absent", "foreign"] {
        spec.pool_id = BudgetPoolId::new(id);
        assert!(matches!(client.budgets().create_pool(&spec).await,
            Err(SdkError::BudgetPoolOutcomeUnknown {pool_id}) if pool_id == id));
    }
    spec.pool_id = BudgetPoolId::new("different");
    spec.pricing_version = "v2".into();
    assert!(
        client
            .budgets()
            .create_pool(&spec)
            .await
            .unwrap_err()
            .is_conflict()
    );
    assert_eq!(posts.load(Ordering::SeqCst), 4);
    task.abort();
}

#[tokio::test]
async fn pool_batch_requires_every_ordered_receipt_and_never_reposts() {
    let posts = Arc::new(AtomicUsize::new(0));
    let writes = posts.clone();
    let gets = Arc::new(AtomicUsize::new(0));
    let reads = gets.clone();
    let state = |id: &str| {
        json!({"poolId":id, "namespace":"default", "maxCostMicroUsd":123,
               "pricingVersion":"v1", "spentMicroUsd":10, "heldMicroUsd":5})
    };
    let app = Router::new()
        .route(
            "/v1/budget-pools:batch",
            post(move |Json(body): Json<serde_json::Value>| {
                writes.fetch_add(1, Ordering::SeqCst);
                async move {
                    let id = body["pools"][1]["poolId"].as_str().unwrap();
                    let mut pools = vec![state("first"), state(id)];
                    match id {
                        "late" | "missing" => {
                            return (
                                StatusCode::GATEWAY_TIMEOUT,
                                Json(json!({
                                    "code":"write_outcome_unknown", "safeToRetry":false,
                                    "poolIds":["first", id]
                                })),
                            );
                        }
                        "short" => pools.truncate(1),
                        "reversed" => pools.reverse(),
                        "foreign" => pools[1]["namespace"] = json!("other"),
                        "cost" => pools[1]["maxCostMicroUsd"] = json!(321),
                        "pricing" => pools[1]["pricingVersion"] = json!("v2"),
                        _ => {}
                    }
                    (StatusCode::OK, Json(json!({"pools":pools})))
                }
            }),
        )
        .route(
            "/v1/budget-pools/{id}",
            axum::routing::get(move |Path(id): Path<String>| {
                reads.fetch_add(1, Ordering::SeqCst);
                async move {
                    if id == "missing" {
                        return (StatusCode::NOT_FOUND, Json(json!({})));
                    }
                    (StatusCode::OK, Json(state(&id)))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let client =
        KaryonClient::with_servers(vec![url.clone(), url], None, Namespace::new("default"))
            .unwrap();
    let spec = |id: &str| BudgetPoolSpec {
        pool_id: BudgetPoolId::new(id),
        namespace: Namespace::new("default"),
        max_cost_micro_usd: 123,
        pricing_version: "v1".into(),
    };
    for invalid in [vec![], vec![spec("first"), spec("first")]] {
        let err = client.budgets().create_pools(&invalid).await.unwrap_err();
        assert_eq!(err.status_code(), Some(400));
        assert_eq!(posts.load(Ordering::SeqCst), 0);
    }
    for id in [
        "ok", "short", "reversed", "foreign", "cost", "pricing", "late", "missing",
    ] {
        let req = [spec("first"), spec(id)];
        let result = client.budgets().create_pools(&req).await;
        assert_eq!(posts.swap(0, Ordering::SeqCst), 1, "{id}");
        let expected_reads = if matches!(id, "late" | "missing") {
            2
        } else {
            0
        };
        assert_eq!(gets.swap(0, Ordering::SeqCst), expected_reads, "{id}");
        match id {
            "ok" | "late" => {
                let rows = result.unwrap();
                assert_eq!(rows.len(), 2);
                for (row, spec) in rows.iter().zip(req) {
                    assert_eq!(row.pool_id, spec.pool_id);
                    assert_eq!((row.spent_micro_usd, row.held_micro_usd), (10, 5));
                }
            }
            "cost" | "pricing" => assert!(result.unwrap_err().is_conflict()),
            _ => assert!(matches!(result,
                Err(SdkError::BudgetPoolBatchOutcomeUnknown { pool_ids })
                    if pool_ids == ["first", id])),
        }
    }
    task.abort();
}

#[tokio::test]
async fn unknown_turn_is_distinct_from_busy_and_never_reposted_to_another_seed() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let app = Router::new().route(
        "/v1/capsules/{id}/turns",
        post(move || {
            count.fetch_add(1, Ordering::SeqCst);
            async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error":"outcome unavailable", "code":"turn_outcome_unknown",
                        "safeToRetry":false
                    })),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let client =
        KaryonClient::with_servers(vec![url.clone(), url], None, Namespace::new("default"))
            .unwrap();
    let err = client
        .capsules()
        .run_turn(&CapsuleId::new("offline"), "once", None)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(409));
    assert!(!err.is_capsule_busy());
    assert!(matches!(err, SdkError::TurnOutcomeUnknown));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
}
