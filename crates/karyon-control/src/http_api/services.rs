use super::{
    HttpAppState, header_str, resolve_caller_identity_consistent,
    resolve_caller_namespace_consistent,
};
use crate::reconciler::service_ledger::{BindingKey, ServiceCommand, ServiceKey, ServiceView};
use crate::{CommandOutput, ControlError};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use karyon_schema::{AgentServiceSpec, BudgetPoolId, Namespace, WorkloadId, validate_capsule_spec};
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

pub(super) fn routes() -> Router<HttpAppState> {
    Router::new()
        .route("/v1/services", get(list).post(create))
        .route("/v1/services/{id}", get(read).delete(remove))
        .route(
            "/v1/services/{id}/events",
            get(events)
                .post(ingest)
                .layer(axum::extract::DefaultBodyLimit::max(32 * 1024)),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateBody {
    #[serde(flatten)]
    spec: AgentServiceSpec,
    webhook_secret: String,
    #[serde(default = "default_idle")]
    idle_ttl_ms: u64,
    #[serde(default = "default_cost")]
    max_cost_micro_usd: u64,
}
fn default_idle() -> u64 {
    60_000
}
fn default_cost() -> u64 {
    50_000_000
}

fn key(namespace: Namespace, id: String) -> ServiceKey {
    ServiceKey {
        namespace,
        service: WorkloadId::new(id),
    }
}

async fn create(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(body): Json<CreateBody>,
) -> Result<(StatusCode, Json<ServiceView>), ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let ns = caller.namespace;
    let mut spec = body.spec;
    if spec.namespace != ns {
        return Err(ControlError::Forbidden(
            "AgentService Namespace does not match caller".into(),
        ));
    }
    spec.template.namespace = ns.clone();
    state
        .service
        .authorize_and_resolve_mounts(&mut spec.template, &ns, caller.is_admin)?;
    validate_capsule_spec(&spec.template).map_err(|e| ControlError::BadRequest(e.to_string()))?;
    if spec.template.agent.driver == "exec"
        && spec
            .template
            .agent
            .args
            .iter()
            .take_while(|a| a.starts_with('-') && *a != "--")
            .position(|a| a.contains('c'))
            .is_some_and(|i| i + 1 == spec.template.agent.args.len())
    {
        return Err(ControlError::BadRequest(
            "an exec AgentService using -c must supply its command in template.agent.args".into(),
        ));
    }
    if spec.workload_id.0.trim().is_empty()
        || spec.dedup_key_expression.trim().is_empty()
        || body.webhook_secret.is_empty()
        || body.idle_ttl_ms > i64::MAX as u64
        || body.max_cost_micro_usd > i64::MAX as u64
    {
        return Err(ControlError::BadRequest(
            "invalid AgentService spec, webhookSecret, idleTtlMs or maxCostMicroUsd".into(),
        ));
    }
    let key = key(ns, spec.workload_id.0.clone());
    let pool = spec.template.budget_pool_id.clone().unwrap_or_else(|| {
        BudgetPoolId::new(format!("svc_pool_{}", uuid::Uuid::new_v4().simple()))
    });
    state
        .service
        .service_command(ServiceCommand::Create {
            spec: Box::new(spec),
            pool,
            idle_ttl_ms: body.idle_ttl_ms,
            max_cost: body.max_cost_micro_usd,
            webhook_key: body.webhook_secret,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(state.service.engine().service_view(&key)?),
    ))
}
async fn list(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ServiceView>>, ControlError> {
    let ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let db = state.service.engine();
    Ok(Json(
        db.service_ids(&ns)?
            .into_iter()
            .map(|service| {
                db.service_view(&ServiceKey {
                    namespace: ns.clone(),
                    service,
                })
            })
            .collect::<Result<_, _>>()?,
    ))
}
async fn read(
    State(state): State<HttpAppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ServiceView>, ControlError> {
    let ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    Ok(Json(state.service.engine().service_view(&key(ns, id))?))
}
async fn remove(
    State(state): State<HttpAppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ControlError> {
    let ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    state
        .service
        .service_command(ServiceCommand::Delete { key: key(ns, id) })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebhookEvent {
    event_id: String,
    payload: Value,
}

async fn ingest(
    State(state): State<HttpAppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ControlError> {
    // A webhook sender authenticates with the service-specific key; no administrative bearer is needed.
    let ns = header_str(&headers, "X-Karyon-Namespace")
        .map(Namespace::new)
        .unwrap_or_default();
    let owner = key(ns, id);
    let invalid = || ControlError::Unauthorized("invalid AgentService webhook signature".into());
    let signature = header_str(&headers, "X-Karyon-Signature")
        .and_then(|s| s.strip_prefix("sha256="))
        .ok_or_else(invalid)?;
    let signature = hex::decode(signature).map_err(|_| invalid())?;
    let (secret, expr) = state.service.engine().service_webhook(&owner)?;
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        &body,
        &signature,
    )
    .map_err(|_| invalid())?;
    let alert: WebhookEvent =
        serde_json::from_slice(&body).map_err(|e| ControlError::BadRequest(e.to_string()))?;
    if alert.event_id.trim().is_empty() {
        return Err(ControlError::BadRequest("eventId is required".into()));
    }
    let dedup = crate::reconciler::service::dedup_key(&expr, &alert.payload).ok_or_else(|| {
        ControlError::BadRequest("Dedup Key expression did not resolve to a nonempty scalar".into())
    })?;
    let ingest = ServiceCommand::Ingest {
        key: BindingKey { owner, dedup },
        event_id: alert.event_id,
        payload: alert.payload,
    };
    let result = loop {
        let result = state.service.service_command(ingest.clone()).await?;
        if let CommandOutput::ServiceRetryAfterIdle { until } = result {
            let remaining = until.saturating_sub(state.service.engine().clock().now_ms());
            tokio::time::sleep(Duration::from_millis(remaining.max(1) as u64)).await;
        } else {
            break result;
        }
    };
    let CommandOutput::ServiceEventAccepted { seq, replay } = result else {
        return Err(ControlError::InvalidState(
            "unexpected service ingest response".into(),
        ));
    };
    Ok((
        if replay {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        Json(json!({"seq":seq,"replay":replay})),
    )
        .into_response())
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServiceEventsQuery {
    queue_cap: Option<usize>,
    after_seq: Option<u64>,
}

async fn events(
    State(state): State<HttpAppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<ServiceEventsQuery>,
) -> Result<Response, ControlError> {
    let key = key(resolve_caller_namespace_consistent(&state, &headers).await?, id);
    let engine = state.service.engine().clone();
    engine.service_view(&key)?;
    let mut cursor = q
        .after_seq
        .or_else(|| header_str(&headers, "Last-Event-ID").and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or_default();
    let cap = q
        .queue_cap
        .unwrap_or(crate::ws_pty::DEFAULT_SSE_SUBSCRIBER_CAPACITY);
    let (mut feeder, stream) =
        crate::ws_pty::BoundedSseFeeder::channel(cap, state.service.metrics().clone());

    tokio::spawn(async move {
        loop {
            if feeder.is_closed() {
                break;
            }
            let Ok(page) = engine.service_events(&key, cursor) else {
                break;
            };
            if page.is_empty() {
                feeder.flush_pending_gap();
                tokio::time::sleep(Duration::from_millis(75)).await;
                continue;
            }
            for (seq, json) in page {
                cursor = seq;
                if !feeder.try_push_event(seq, "service", json) {
                    return;
                }
            }
        }
        feeder.finish().await;
    });

    Ok(crate::ws_pty::into_keepalive_sse(stream).into_response())
}
