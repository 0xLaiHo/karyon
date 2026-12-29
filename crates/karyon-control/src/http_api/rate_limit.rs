//! Admission is shared across a gateway's routes and connections. No lock is
//! held while the downstream handler runs.

use super::{ErrorBody, header_str};
use crate::ControlMetrics;
use axum::Json;
use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_BUCKETS: usize = 16_384;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewayAdmissionConfig {
    /// Concurrent requests across all tenants. None or zero disables the cap.
    /// Larger values are clamped to the maximum supported by Tokio.
    pub max_inflight_requests: Option<usize>,
    /// Tokens refilled per second per key. None or zero disables rate limiting.
    pub tenant_rate_limit_rps: Option<u32>,
    /// Maximum tokens per key. None or zero uses one second of the configured rate.
    pub tenant_rate_limit_burst: Option<u32>,
}

pub(super) struct GatewayAdmission {
    slots: Option<Arc<Semaphore>>,
    tenants: Option<Mutex<TenantBuckets>>,
    metrics: Arc<ControlMetrics>,
}

impl GatewayAdmission {
    pub(super) fn new(config: GatewayAdmissionConfig, metrics: Arc<ControlMetrics>) -> Self {
        let slots = config
            .max_inflight_requests
            .filter(|&n| n > 0)
            .map(|n| Arc::new(Semaphore::new(n.min(Semaphore::MAX_PERMITS))));
        let tenants = config
            .tenant_rate_limit_rps
            .filter(|&rps| rps > 0)
            .map(|rps| {
                let burst = config
                    .tenant_rate_limit_burst
                    .filter(|&n| n > 0)
                    .unwrap_or(rps);
                Mutex::new(TenantBuckets {
                    rps: f64::from(rps),
                    burst: f64::from(burst),
                    stale_after: Duration::from_secs(u64::from(burst.div_ceil(rps)).max(60)),
                    buckets: HashMap::new(),
                })
            });
        Self {
            slots,
            tenants,
            metrics,
        }
    }
}

fn exempt(path: &str) -> bool {
    matches!(path, "/v1/health" | "/livez" | "/readyz" | "/metrics")
        || path.starts_with("/internal/v1/")
}

fn tenant_key(headers: &HeaderMap) -> String {
    if let Some((scheme, token)) =
        header_str(headers, "authorization").and_then(|value| value.split_once(' '))
        && scheme.eq_ignore_ascii_case("bearer")
        && !token.trim().is_empty()
    {
        let digest = Sha256::digest(token.trim().as_bytes());
        return format!("key:{}", hex::encode(&digest[..8]));
    }
    match header_str(headers, "x-karyon-namespace") {
        // HeaderValue::to_str accepts only visible ASCII and horizontal tabs.
        Some(ns) => format!("ns:{ns:.128}"),
        None => "anonymous".into(),
    }
}

struct Bucket {
    tokens: f64,
    last_seen: Instant,
}

struct TenantBuckets {
    rps: f64,
    burst: f64,
    stale_after: Duration,
    buckets: HashMap<String, Bucket>,
}

impl TenantBuckets {
    fn consume(&mut self, key: String, now: Instant) -> Result<(), u64> {
        if self.buckets.len() == MAX_BUCKETS && !self.buckets.contains_key(&key) {
            self.make_room(now);
        }
        let bucket = self.buckets.entry(key).or_insert(Bucket {
            tokens: self.burst,
            last_seen: now,
        });
        let elapsed = now.duration_since(bucket.last_seen).as_secs_f64();
        bucket.last_seen = now;
        bucket.tokens = (bucket.tokens + elapsed * self.rps).min(self.burst);
        if bucket.tokens < 1.0 {
            return Err(((1.0 - bucket.tokens) / self.rps).ceil().max(1.0) as u64);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    fn make_room(&mut self, now: Instant) {
        self.buckets
            .retain(|_, bucket| now.duration_since(bucket.last_seen) < self.stale_after);
        if self.buckets.len() == MAX_BUCKETS {
            // Amortize the scan under sustained key churn. Break timestamp ties
            // by key so even a coarse clock only evicts the oldest tenth.
            let mut order: Vec<_> = self
                .buckets
                .iter()
                .map(|(key, bucket)| (bucket.last_seen, key.as_str()))
                .collect();
            let (_, cutoff, _) = order.select_nth_unstable(MAX_BUCKETS / 10 - 1);
            let (at, name) = (cutoff.0, cutoff.1.to_owned());
            self.buckets
                .retain(|key, bucket| (bucket.last_seen, key.as_str()) > (at, name.as_str()));
        }
    }
}

fn reject(status: StatusCode, retry_after: u64, message: &str) -> Response {
    (
        status,
        [(header::RETRY_AFTER, retry_after.to_string())],
        Json(ErrorBody {
            error: message.into(),
        }),
    )
        .into_response()
}

pub(super) async fn admit_request(
    State(gateway): State<Arc<GatewayAdmission>>,
    request: Request,
    next: Next,
) -> Response {
    if exempt(request.uri().path()) {
        return next.run(request).await;
    }

    // Check capacity first so a 503 never consumes a tenant's token.
    let permit = if let Some(slots) = &gateway.slots {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            gateway
                .metrics
                .http_concurrency_rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                1,
                "server overloaded: max inflight requests reached",
            );
        };
        Some(permit)
    } else {
        None
    };
    if let Some(tenants) = &gateway.tenants {
        let key = tenant_key(request.headers());
        let result = tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .consume(key, Instant::now());
        if let Err(retry_after) = result {
            gateway
                .metrics
                .http_rate_limited_total
                .fetch_add(1, Ordering::Relaxed);
            return reject(
                StatusCode::TOO_MANY_REQUESTS,
                retry_after,
                "rate limit exceeded",
            );
        }
    }
    let guards = (gateway.metrics.track_http_request(), permit);
    let response = next.run(request).await;
    response.map(|body| track_body(body, guards))
}

fn track_body(body: Body, guards: impl Send + 'static) -> Body {
    // Buffered responses and HTTP upgrades are finished when the handler returns.
    // The gateway's SSE and file streams have no exact body hint or trailers.
    if body.size_hint().exact().is_some() {
        return body;
    }
    Body::from_stream(futures::stream::unfold(
        (body.into_data_stream(), guards),
        |(mut stream, guards)| async move {
            let chunk = stream.next().await?;
            Some((chunk, (stream, guards)))
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ControlService, HttpAuthConfig, StateEngine, build_http_router_with_auth};
    use axum::http::HeaderValue;
    use std::net::SocketAddr;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    fn gateway(config: GatewayAdmissionConfig) -> GatewayAdmission {
        GatewayAdmission::new(config, Arc::new(ControlMetrics::new()))
    }

    #[test]
    fn probe_exemptions_only_match_exact_paths_and_the_internal_prefix() {
        for path in [
            "/v1/health/",
            "/livez/extra",
            "/readyz2",
            "/metrics.json",
            "/internal/v1",
            "/internal/v10/cas",
        ] {
            assert!(!exempt(path), "{path}");
        }
    }

    #[test]
    fn tenant_key_precedence_trimming_and_bounds() {
        let mut headers = HeaderMap::new();
        assert_eq!(tenant_key(&headers), "anonymous");
        headers.insert("x-karyon-namespace", HeaderValue::from_static("   "));
        assert_eq!(tenant_key(&headers), "anonymous");
        headers.insert("x-karyon-namespace", HeaderValue::from_static("  team  "));
        for value in ["Basic abc", "Bearer   ", "BearerOther abc"] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(tenant_key(&headers), "ns:team");
        }
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bEaReR   abc  "),
        );
        assert_eq!(tenant_key(&headers), "key:ba7816bf8f01cfea");
        headers.insert("x-karyon-namespace", "a".repeat(200).parse().unwrap());
        assert_eq!(tenant_key(&headers), "key:ba7816bf8f01cfea");
        headers.remove(header::AUTHORIZATION);
        assert_eq!(tenant_key(&headers), format!("ns:{}", "a".repeat(128)));
    }

    #[test]
    fn defaults_and_zero_limits_are_disabled() {
        let disabled = GatewayAdmissionConfig::default();
        assert_eq!(HttpAuthConfig::open_local_dev().admission, disabled);
        assert_eq!(
            HttpAuthConfig::with_admin_token("admin").admission,
            disabled
        );
        assert_eq!(
            HttpAuthConfig::with_namespace_keys(HashMap::new()).admission,
            disabled
        );
        for config in [
            disabled,
            GatewayAdmissionConfig {
                max_inflight_requests: Some(0),
                tenant_rate_limit_rps: Some(0),
                tenant_rate_limit_burst: Some(10),
            },
        ] {
            let state = gateway(config);
            assert!(state.slots.is_none() && state.tenants.is_none());
        }
        let state = gateway(GatewayAdmissionConfig {
            max_inflight_requests: Some(usize::MAX),
            ..disabled
        });
        assert_eq!(
            state.slots.unwrap().available_permits(),
            Semaphore::MAX_PERMITS
        );
    }

    #[test]
    fn fractional_refill_survives_rejections_and_stops_at_capacity() {
        for burst in [None, Some(0)] {
            let state = gateway(GatewayAdmissionConfig {
                tenant_rate_limit_rps: Some(2),
                tenant_rate_limit_burst: burst,
                ..Default::default()
            });
            let mut tenants = state.tenants.unwrap().into_inner().unwrap();
            let start = Instant::now();
            let mut consume =
                |ms| tenants.consume("ns:a".into(), start + Duration::from_millis(ms));
            assert_eq!(consume(0), Ok(()));
            assert_eq!(consume(0), Ok(()));
            assert_eq!(consume(250), Err(1));
            assert_eq!(consume(500), Ok(()));
            assert_eq!(consume(500), Err(1));
            assert_eq!(consume(10_000), Ok(()));
            assert_eq!(consume(10_000), Ok(()));
            assert_eq!(consume(10_000), Err(1));
        }
    }

    #[test]
    fn token_flood_is_bounded_and_evicts_stale_then_oldest() {
        let state = gateway(GatewayAdmissionConfig {
            tenant_rate_limit_rps: Some(1),
            tenant_rate_limit_burst: Some(120),
            ..Default::default()
        });
        let mut tenants = state.tenants.unwrap().into_inner().unwrap();
        let mut headers = HeaderMap::new();
        let mut key = |i: usize| {
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer token-{i}").parse().unwrap(),
            );
            tenant_key(&headers)
        };
        let start = Instant::now();
        for i in 0..MAX_BUCKETS {
            tenants
                .consume(key(i), start + Duration::from_micros(i as u64))
                .unwrap();
        }
        // An existing key at capacity needs no eviction. Refresh it so it survives churn.
        tenants
            .consume(key(0), start + Duration::from_secs(61))
            .unwrap();
        assert_eq!(tenants.buckets.len(), MAX_BUCKETS);
        for i in MAX_BUCKETS..2 * MAX_BUCKETS {
            tenants
                .consume(key(i), start + Duration::from_secs(62))
                .unwrap();
            assert!(tenants.buckets.len() <= MAX_BUCKETS);
            if i == MAX_BUCKETS {
                assert_eq!(tenants.buckets.len(), MAX_BUCKETS - MAX_BUCKETS / 10 + 1);
                assert!(tenants.buckets.contains_key(&key(0)));
                assert!(!tenants.buckets.contains_key(&key(1)));
            }
        }
        // Once fully refilled, all idle entries can be removed in the first pass.
        tenants.make_room(start + Duration::from_secs(182));
        assert!(tenants.buckets.is_empty());
    }

    fn assert_metrics(text: &str, rate: u64, concurrency: u64, inflight: u64) {
        for (name, kind, value) in [
            ("karyon_http_rate_limited_total", "counter", rate),
            (
                "karyon_http_concurrency_rejected_total",
                "counter",
                concurrency,
            ),
            ("karyon_http_inflight_requests", "gauge", inflight),
        ] {
            assert!(
                text.contains(&format!("# TYPE {name} {kind}\n{name} {value}\n")),
                "{name}"
            );
        }
    }

    #[test]
    fn unwinding_releases_only_the_panicking_requests_gauge_guard() {
        let metrics = Arc::new(ControlMetrics::new());
        let other = metrics.track_http_request();
        let result = std::panic::catch_unwind(|| {
            let _request = metrics.track_http_request();
            panic!("handler failed");
        });
        assert!(result.is_err());
        assert_metrics(&metrics.render_prometheus(), 0, 0, 1);
        drop(other);
        assert_metrics(&metrics.render_prometheus(), 0, 0, 0);
    }

    #[tokio::test]
    async fn streaming_body_keeps_guards_until_eof_or_drop() {
        let metrics = Arc::new(ControlMetrics::new());
        let slots = Arc::new(Semaphore::new(1));
        for disconnect in [true, false] {
            let guards = (
                metrics.track_http_request(),
                slots.clone().try_acquire_owned().unwrap(),
            );
            let body = Body::from_stream(futures::stream::iter([Ok::<_, std::io::Error>("data")]));
            let body = track_body(body, guards);
            assert_eq!(slots.available_permits(), 0);
            assert_metrics(&metrics.render_prometheus(), 0, 0, 1);
            if disconnect {
                drop(body);
            } else {
                assert_eq!(axum::body::to_bytes(body, 4).await.unwrap(), "data");
            }
            assert_eq!(slots.available_permits(), 1);
            assert_metrics(&metrics.render_prometheus(), 0, 0, 0);
        }
    }

    struct Server {
        _dir: tempfile::TempDir,
        task: tokio::task::JoinHandle<()>,
        addr: SocketAddr,
        client: reqwest::Client,
        metrics: Arc<ControlMetrics>,
    }

    impl Server {
        async fn start(config: GatewayAdmissionConfig) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let engine = StateEngine::open(
                &dir.path().join("control.sqlite"),
                Arc::new(karyon_schema::SystemClock),
            )
            .unwrap();
            let service = ControlService::new(
                Arc::new(engine),
                karyon_broker::CapsuleTokenSigner::generate(),
            );
            let metrics = service.metrics().clone();
            let router = build_http_router_with_auth(
                service,
                HttpAuthConfig::open_local_dev().with_admission(config),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            Self {
                _dir: dir,
                task,
                addr,
                client,
                metrics,
            }
        }

        fn get(&self, path: &str) -> reqwest::RequestBuilder {
            self.client.get(format!("http://{}{path}", self.addr))
        }

        async fn wait_for_inflight(&self, n: u64) {
            let expected = format!("karyon_http_inflight_requests {n}\n");
            tokio::time::timeout(Duration::from_secs(5), async {
                while !self.metrics.render_prometheus().contains(&expected) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("inflight gauge did not settle");
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn assert_rejection(response: reqwest::Response, status: StatusCode, error: &str) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        assert!(
            response
                .headers()
                .contains_key(karyon_schema::TRACEPARENT_HEADER)
        );
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({ "error": error })
        );
    }

    #[tokio::test]
    async fn bearer_keys_in_one_namespace_have_independent_bursts_across_routes() {
        let server = Server::start(GatewayAdmissionConfig {
            tenant_rate_limit_rps: Some(1),
            tenant_rate_limit_burst: Some(2),
            ..Default::default()
        })
        .await;
        let request = |key: &str| {
            server
                .get("/v1/nodes")
                .header("x-karyon-namespace", "shared")
                .bearer_auth(key)
                .send()
        };
        assert_eq!(request("a").await.unwrap().status(), StatusCode::OK);
        assert_eq!(request("a").await.unwrap().status(), StatusCode::OK);
        let (a, b) = tokio::join!(
            server
                .get("/v1/openapi.json")
                .header(header::AUTHORIZATION, "bEaReR a")
                .send(),
            request("b"),
        );
        assert_rejection(
            a.unwrap(),
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        )
        .await;
        assert_eq!(b.unwrap().status(), StatusCode::OK);
        assert_metrics(&server.metrics.render_prometheus(), 1, 0, 0);
    }

    #[tokio::test]
    async fn overloaded_gateway_preserves_probes_internal_auth_and_recovers_on_disconnect() {
        let server = Server::start(GatewayAdmissionConfig {
            max_inflight_requests: Some(1),
            tenant_rate_limit_rps: Some(1),
            tenant_rate_limit_burst: Some(1),
        })
        .await;
        // Hold the sole slot in a real JSON extractor without completing its body.
        let mut pending = TcpStream::connect(server.addr).await.unwrap();
        pending.write_all(
            b"POST /v1/blackboard/leases HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{"
        ).await.unwrap();
        server.wait_for_inflight(1).await;
        let request = || {
            server
                .get("/v1/nodes")
                .header("x-karyon-namespace", "team")
                .send()
        };
        assert_rejection(
            request().await.unwrap(),
            StatusCode::SERVICE_UNAVAILABLE,
            "server overloaded: max inflight requests reached",
        )
        .await;
        for path in ["/v1/health", "/livez", "/readyz?probe=1"] {
            assert_eq!(
                server.get(path).send().await.unwrap().status(),
                StatusCode::OK
            );
        }
        let internal = server.get("/internal/v1/cas/example").send().await.unwrap();
        assert_eq!(internal.status(), StatusCode::UNAUTHORIZED);
        let scrape = server.get("/metrics").send().await.unwrap();
        assert_eq!(scrape.status(), StatusCode::OK);
        assert_metrics(&scrape.text().await.unwrap(), 0, 1, 1);
        drop(pending);
        server.wait_for_inflight(0).await;

        // The 503 did not charge this namespace. Both success and 429 free the slot.
        assert_eq!(request().await.unwrap().status(), StatusCode::OK);
        assert_rejection(
            request().await.unwrap(),
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        )
        .await;
        let other = server
            .get("/v1/nodes")
            .header("x-karyon-namespace", "other")
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::OK);
        assert_metrics(&server.metrics.render_prometheus(), 1, 1, 0);
    }
}
