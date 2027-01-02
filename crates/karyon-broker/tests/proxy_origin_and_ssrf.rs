use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use karyon_broker::{
    BROKER_AUDIENCE, BrokerProxyConfig, BrokerProxyServer, CapsuleBrokerRegistry,
    CapsuleTokenSigner, ConnectDialer, ControlBudgetClient, DnsResolver, EgressConnectProxy,
    EgressDenyReason, LLM_PROXY_PATHS, SseUsageMeter, UpstreamAuthScheme, UpstreamRoute, Vault,
    validate_connect_destination,
};
use karyon_control::{ControlCommand, ControlStateBudgetAuthority, StateEngine};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, CapsuleId, CapsuleTokenClaims, Epoch, ManualTestClock, Namespace,
    NodeId, PricingCatalog, SecurityPolicy, TokenUsage,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Clone)]
struct MockUpstreamState {
    requests: Arc<Mutex<Vec<(String, HeaderMap)>>>,
    mode: Arc<Mutex<MockUpstreamMode>>,
}

#[derive(Clone, Copy, Debug)]
enum MockUpstreamMode {
    AnthropicCumulativeSse,
    OpenAiResponsesSse,
    DropMidStreamWithoutUsage,
    NonStreamingJson,
}

async fn mock_upstream_handler(
    State(st): State<MockUpstreamState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Response {
    let target = uri.path_and_query().expect("request target");
    st.requests
        .lock()
        .await
        .push((target.to_string(), headers.clone()));
    let credential = headers
        .get("x-api-key")
        .or_else(|| headers.get("authorization"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let credential = credential.strip_prefix("Bearer ").unwrap_or(credential);
    let mode = *st.mode.lock().await;
    match mode {
        MockUpstreamMode::AnthropicCumulativeSse => {
            // Deliberately split JSON lines across awkward mid-line chunk boundaries AND emit
            // multiple cumulative `message_delta` events so naive addition would double-count!
            let full = concat!(
                "event: message_start\n",
                "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":500,\"output_tokens\":10}}}\n\n",
                "event: message_delta\n",
                "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n",
                "event: message_delta\n",
                "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":100}}\n\n",
                "event: message_stop\n",
                "data: {\"type\":\"message_stop\"}\n\n"
            );
            let full = format!(": upstream echoed {credential}\n\n{full}");
            // Split into tiny 17-byte chunks right through keys & numbers
            let chunks: Vec<Result<Bytes, std::io::Error>> = full
                .as_bytes()
                .chunks(17)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            let stream = futures::stream::iter(chunks);
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .expect("sse resp")
        }
        MockUpstreamMode::OpenAiResponsesSse => {
            let full = concat!(
                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n",
                "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":2000,\"input_tokens_details\":{\"cached_tokens\":400},\"output_tokens\":500}}}\n\n",
                "data: [DONE]\n\n"
            );
            let full = format!(": upstream echoed {credential}\n\n{full}");
            let chunks: Vec<Result<Bytes, std::io::Error>> = full
                .as_bytes()
                .chunks(13)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(futures::stream::iter(chunks)))
                .expect("openai sse resp")
        }
        MockUpstreamMode::DropMidStreamWithoutUsage => {
            let stream = futures::stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok(Bytes::from_static(
                            b"data: {\"type\":\"content_block_delta\"}\n\n",
                        )),
                        1,
                    )),
                    1 => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "simulated upstream TCP reset mid-stream",
                            )),
                            2,
                        ))
                    }
                    _ => None,
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .expect("drop sse resp")
        }
        MockUpstreamMode::NonStreamingJson => {
            let body = serde_json::json!({
                "route": uri.path(),
                "echo": credential,
                "model": "gpt-5",
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("json resp")
        }
    }
}

struct MockUpstream {
    base_url: String,
    state: MockUpstreamState,
    task: tokio::task::JoinHandle<()>,
}

impl MockUpstream {
    async fn start(mode: MockUpstreamMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let base_url = format!("http://{}", listener.local_addr().expect("mock address"));
        let state = MockUpstreamState {
            requests: Arc::default(),
            mode: Arc::new(Mutex::new(mode)),
        };
        // Record every path, including unexpected paths which a route-specific mock might miss.
        let app = Router::new()
            .fallback(mock_upstream_handler)
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve mock upstream");
        });
        Self {
            base_url,
            state,
            task,
        }
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const ANTHROPIC_KEY: &str = "sk-ant-host-only-secret";
const OPENAI_KEY: &str = "sk-oai-host-only-secret";
const COMPAT_KEY: &str = "sk-custom-host-only-secret";

struct TestBrokerHarness {
    _tmp: tempfile::TempDir,
    engine: Arc<StateEngine>,
    signer: CapsuleTokenSigner,
    proxy: BrokerProxyServer,
    upstreams: HashMap<&'static str, MockUpstream>,
    namespace: Namespace,
    pool_id: BudgetPoolId,
    client: reqwest::Client,
}

impl TestBrokerHarness {
    async fn start(pool_max_micro_usd: u64) -> Self {
        Self::with_upstreams(
            pool_max_micro_usd,
            &[(
                "upstream-key",
                "sk-host-only-real-upstream-secret",
                MockUpstreamMode::AnthropicCumulativeSse,
            )],
            |mocks| {
                BrokerProxyConfig::single_upstream(&mocks["upstream-key"].base_url, "upstream-key")
            },
        )
        .await
    }

    async fn multi_upstream() -> Self {
        Self::with_upstreams(
            1_000_000,
            &[
                (
                    "anthropic",
                    ANTHROPIC_KEY,
                    MockUpstreamMode::AnthropicCumulativeSse,
                ),
                ("openai", OPENAI_KEY, MockUpstreamMode::OpenAiResponsesSse),
                (
                    "custom-compat",
                    COMPAT_KEY,
                    MockUpstreamMode::NonStreamingJson,
                ),
            ],
            |mocks| {
                let anthropic = UpstreamRoute::new(
                    &mocks["anthropic"].base_url,
                    "anthropic",
                    UpstreamAuthScheme::XApiKey,
                )
                .with_header("anthropic-version", "2023-06-01");
                let openai = UpstreamRoute::new(
                    &mocks["openai"].base_url,
                    "openai",
                    UpstreamAuthScheme::Bearer,
                )
                .with_header("openai-beta", "configured-default");
                let compat = UpstreamRoute::new(
                    format!("{}/v1", mocks["custom-compat"].base_url),
                    "custom-compat",
                    UpstreamAuthScheme::Bearer,
                );
                let mut config = BrokerProxyConfig::default_multi_upstream()
                    .with_provider("anthropic", anthropic.clone())
                    .with_provider("openai", openai.clone())
                    .with_provider("gateway", compat.clone())
                    .with_provider("custom-compat", compat)
                    .with_route("/custom/completions", openai.clone())
                    .with_route("/v1/messages", anthropic);
                for &path in LLM_PROXY_PATHS.iter().filter(|&&p| p != "/v1/messages") {
                    config = config.with_route(path, openai.clone());
                }
                config
            },
        )
        .await
    }

    async fn with_upstreams(
        pool_max_micro_usd: u64,
        providers: &[(&'static str, &str, MockUpstreamMode)],
        configure: impl FnOnce(&HashMap<&'static str, MockUpstream>) -> BrokerProxyConfig,
    ) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
        let engine = Arc::new(
            StateEngine::open(&tmp.path().join("control.sqlite"), clock).expect("open control"),
        );
        let ns = Namespace::new("ns-proxy");
        let pool_id = BudgetPoolId::new("pool-proxy");

        engine
            .apply(ControlCommand::RegisterNode {
                node_id: NodeId::new("node-1"),
                instance_id: "inst-1".into(),
            })
            .expect("reg node");
        engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: pool_id.clone(),
                    namespace: ns.clone(),
                    max_cost_micro_usd: pool_max_micro_usd,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .expect("create pool");

        let vault = Arc::new(
            Vault::open(
                &tmp.path().join("vault.sqlite"),
                Vault::generate_master_key(),
            )
            .expect("open vault"),
        );
        let mut upstreams = HashMap::new();
        for &(id, secret, mode) in providers {
            vault
                .put_secret(&ns, id, id, secret, None, None)
                .expect("put mock credential");
            upstreams.insert(id, MockUpstream::start(mode).await);
        }

        let signer = CapsuleTokenSigner::generate();
        let registry = Arc::new(
            CapsuleBrokerRegistry::new(signer.clone(), tmp.path().join("sockets"))
                .expect("registry"),
        );

        for cap in ["cap_parent", "cap_child"] {
            let cid = CapsuleId::new(cap);
            engine
                .apply(ControlCommand::RegisterCapsule {
                    capsule_id: cid.clone(),
                    namespace: ns.clone(),
                    node_id: NodeId::new("node-1"),
                    budget_pool_id: pool_id.clone(),
                    family_baseline_id: "base-0".into(),
                    initial_generation_id: format!("gen-{cap}"),
                    epoch: Epoch(1),
                })
                .expect("reg capsule");
            registry
                .stage_capsule_origin(cid, ns.clone(), pool_id.clone(), Epoch(1), true)
                .await
                .expect("stage origin");
        }

        let authority = Arc::new(ControlStateBudgetAuthority::new(engine.clone()));
        let budget = ControlBudgetClient::new(authority);
        let config = configure(&upstreams);
        let proxy = BrokerProxyServer::new(registry, vault, budget, config).expect("proxy");
        proxy
            .spawn_capsule_listener(CapsuleId::new("cap_parent"))
            .await
            .expect("spawn parent");
        proxy
            .spawn_capsule_listener(CapsuleId::new("cap_child"))
            .await
            .expect("spawn child");

        Self {
            _tmp: tmp,
            engine,
            signer,
            proxy,
            upstreams,
            namespace: ns,
            pool_id,
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
        }
    }

    fn mint_token(&self, capsule_id: &str, epoch: Epoch) -> String {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis() as i64;
        self.mint_token_at(capsule_id, epoch, now_ms)
    }

    fn mint_token_at(&self, capsule_id: &str, epoch: Epoch, now_ms: i64) -> String {
        self.signer
            .mint(&CapsuleTokenClaims {
                sub: CapsuleId::new(capsule_id),
                namespace: self.namespace.clone(),
                budget_pool_id: self.pool_id.clone(),
                epoch,
                aud: BROKER_AUDIENCE.to_owned(),
                iat_ms: now_ms,
                exp_ms: now_ms + 3_600_000,
            })
            .expect("mint token")
    }

    async fn post_via_capsule_listener(
        &self,
        listener_capsule_id: &str,
        presented_token: &str,
        path: &str,
        body: serde_json::Value,
        reserve_micro_usd: Option<u64>,
    ) -> reqwest::Response {
        let addr = self
            .proxy
            .listener_addr(&CapsuleId::new(listener_capsule_id))
            .await
            .expect("listener exists");
        let mut req = self
            .client
            .post(format!("http://{addr}{path}"))
            .header("authorization", format!("Bearer {presented_token}"))
            .json(&body);
        if let Some(r) = reserve_micro_usd {
            req = req.header("x-karyon-reserve-micro-usd", r.to_string());
        }
        req.send().await.expect("send request")
    }
}

#[tokio::test]
async fn colocated_provider_routes_use_their_own_credentials_and_settle_one_pool() {
    let h = TestBrokerHarness::multi_upstream().await;
    let token = h.mint_token("cap_parent", Epoch(1));
    let addr = h
        .proxy
        .listener_addr(&CapsuleId::new("cap_parent"))
        .await
        .unwrap();
    let catalog = PricingCatalog::default_catalog();
    let mut total_cost = 0;

    for (provider, path, forwarded) in [
        ("anthropic", "/v1/messages", "/v1/messages"),
        ("openai", "/v1/responses", "/v1/responses"),
        (
            "custom-compat",
            "/providers/custom-compat/v1/chat/completions",
            "/v1/chat/completions",
        ),
        (
            "custom-compat",
            "/providers/gateway/v1/chat/completions",
            "/v1/chat/completions",
        ),
        (
            "custom-compat",
            "/providers/gateway/v1/responses",
            "/v1/responses",
        ),
        ("openai", "/v1/chat/completions", "/v1/chat/completions"),
        (
            "anthropic",
            "/providers/anthropic/v1/messages",
            "/v1/messages",
        ),
        ("openai", "/custom/completions", "/custom/completions"),
    ] {
        let (key, model, usage, streaming) = match provider {
            "anthropic" => (
                ANTHROPIC_KEY,
                "claude-sonnet-5-5",
                TokenUsage::new(1000, 500, 100),
                true,
            ),
            "openai" => (OPENAI_KEY, "gpt-5", TokenUsage::new(1600, 400, 500), true),
            "custom-compat" => (COMPAT_KEY, "gpt-5", TokenUsage::new(1000, 0, 200), false),
            _ => unreachable!(),
        };
        let mut req = h
            .client
            .post(format!("http://{addr}{path}"))
            .bearer_auth(&token)
            .header("x-api-key", &token)
            .header("host", "guest.invalid")
            .header("cookie", "guest-session=private")
            .header("proxy-authorization", "Basic guest-only")
            .header("x-karyon-guest", "private")
            .header("x-karyon-reserve-micro-usd", "100000")
            .header("accept", "application/json")
            .header("anthropic-beta", "mock-anthropic-feature")
            .header("openai-beta", "mock-openai-feature")
            .json(&serde_json::json!({"model": model, "stream": streaming}));
        if path == "/providers/anthropic/v1/messages" {
            req = req.header("anthropic-version", "caller-version");
        }
        let response = req.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = response.text().await.unwrap();
        assert!(body.contains(if streaming {
            "upstream echoed"
        } else {
            "\"echo\""
        }));
        for forbidden in [ANTHROPIC_KEY, OPENAI_KEY, COMPAT_KEY] {
            assert!(
                !body.contains(forbidden),
                "response leaked credential for {path}"
            );
        }

        for (&name, mock) in &h.upstreams {
            let seen = std::mem::take(&mut *mock.state.requests.lock().await);
            if name != provider {
                assert!(seen.is_empty(), "{path} unexpectedly dispatched to {name}");
                continue;
            }
            assert_eq!(seen.len(), 1, "dispatch count for {path}");
            let (target_path, headers) = &seen[0];
            assert_eq!(target_path, forwarded);
            assert_eq!(headers["host"], mock.base_url.trim_start_matches("http://"));
            if name == "anthropic" {
                assert_eq!(headers["x-api-key"], key);
                assert!(!headers.contains_key("authorization"));
                let version = if path == "/v1/messages" {
                    "2023-06-01"
                } else {
                    "caller-version"
                };
                assert_eq!(headers["anthropic-version"], version);
            } else {
                assert_eq!(
                    headers["authorization"].to_str().unwrap(),
                    format!("Bearer {key}")
                );
                assert!(!headers.contains_key("x-api-key"));
            }
            assert_eq!(headers["accept"], "application/json");
            assert_eq!(headers["anthropic-beta"], "mock-anthropic-feature");
            assert_eq!(headers["openai-beta"], "mock-openai-feature");
            assert!(!headers.contains_key("cookie"));
            assert!(!headers.contains_key("proxy-authorization"));
            assert!(
                headers
                    .keys()
                    .all(|name| !name.as_str().starts_with("x-karyon-"))
            );
            assert!(
                headers
                    .values()
                    .all(|v| !v.to_str().unwrap().contains("kry_cap_"))
            );
        }
        total_cost += catalog.estimate_micro_usd(model, &usage);
        let pool = h.engine.get_budget_pool_state(&h.pool_id).unwrap().unwrap();
        assert_eq!(pool.spent_micro_usd, total_cost, "settled cost for {path}");
        assert_eq!(pool.held_micro_usd, 0, "remaining hold for {path}");
    }
}

#[tokio::test]
async fn only_exact_messages_beta_query_is_forwarded_and_counts_for_replay() {
    let h = TestBrokerHarness::start(1_000_000).await;
    let requests = &h.upstreams["upstream-key"].state.requests;
    let token = h.mint_token("cap_parent", Epoch(1));
    let addr = h
        .proxy
        .listener_addr(&CapsuleId::new("cap_parent"))
        .await
        .unwrap();
    let post = |path: &str, op: &str| {
        h.client
            .post(format!("http://{addr}{path}"))
            .bearer_auth(&token)
            .header("x-karyon-operation-id", op)
            .header("anthropic-beta", "mock-feature")
            .json(&serde_json::json!({"model":"claude-sonnet-5-5", "stream":true}))
            .send()
    };
    let beta = "/v1/messages?beta=true";
    for (path, expected, op) in [
        (beta, beta, "op-beta"),
        ("/v1/messages?beta=true&extra=1", "/v1/messages", "op-extra"),
        ("/v1/responses?beta=true", "/v1/responses", "op-ai"),
    ] {
        let res = post(path, op).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        res.bytes().await.unwrap();
        let (target, headers) = requests.lock().await.pop().unwrap();
        assert_eq!(target, expected);
        assert_eq!(headers["anthropic-beta"], "mock-feature");
    }

    let plain = post("/v1/messages", "op-beta").await.unwrap();
    assert_eq!(plain.status(), StatusCode::CONFLICT);
    let body = plain.text().await.unwrap();
    assert!(body.contains("operation_id_payload_mismatch"));
    assert!(requests.lock().await.is_empty());
}

// Use a literal HTTP request target because URL clients normalize dot segments before dispatch.
async fn raw_post_status(addr: SocketAddr, path: &str, token: Option<&str>) -> StatusCode {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|v| format!("Authorization: Bearer {v}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    response
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .unwrap()
}

#[tokio::test]
async fn routes_authenticate_the_capsule_before_lookup_or_dispatch() {
    let h = TestBrokerHarness::multi_upstream().await;
    let valid = h.mint_token("cap_parent", Epoch(1));
    let expired = h.mint_token_at("cap_parent", Epoch(1), 0);
    let parent = h
        .proxy
        .listener_addr(&CapsuleId::new("cap_parent"))
        .await
        .unwrap();
    let child = h
        .proxy
        .listener_addr(&CapsuleId::new("cap_child"))
        .await
        .unwrap();
    for path in LLM_PROXY_PATHS.iter().copied().chain([
        "/providers/custom-compat/v1/chat/completions",
        "/custom/completions",
    ]) {
        for token in [None, Some("kry_cap_garbage"), Some(expired.as_str())] {
            assert_eq!(
                raw_post_status(parent, path, token).await,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
        assert_eq!(
            raw_post_status(child, path, Some(&valid)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for path in [
        "/providers/../v1/messages",
        "/providers/unknown/v1/messages",
        "/providers/custom-compat/v1/admin",
    ] {
        assert_eq!(
            raw_post_status(parent, path, Some(&valid)).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
        assert_eq!(
            raw_post_status(parent, path, None).await,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
    for mock in h.upstreams.values() {
        assert!(mock.state.requests.lock().await.is_empty());
    }
    let pool = h.engine.get_budget_pool_state(&h.pool_id).unwrap().unwrap();
    assert_eq!((pool.spent_micro_usd, pool.held_micro_usd), (0, 0));
}

fn assert_route(
    config: &BrokerProxyConfig,
    path: &str,
    url: &str,
    id: &str,
    scheme: UpstreamAuthScheme,
) {
    let (route, _) = config.resolve_route(path).expect("configured route");
    assert_eq!(
        (
            &*route.upstream_base_url,
            &*route.credential_id,
            route.auth_scheme
        ),
        (url, id, scheme),
        "{path}"
    );
}

#[test]
fn route_config_layers_defaults_legacy_file_inline_and_provider_overrides() {
    use UpstreamAuthScheme::{Bearer, XApiKey};
    let dir = tempfile::tempdir().unwrap();
    let load = |settings: &[(&str, &str)]| {
        BrokerProxyConfig::load_from_sources(dir.path(), |key| {
            settings
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        })
    };
    let defaults = load(&[]).unwrap();
    let legacy_params = [
        ("KARYON_LLM_UPSTREAM", "http://legacy.test/"),
        ("KARYON_LLM_CREDENTIAL", "legacy-key"),
    ];
    let legacy = load(&legacy_params).unwrap();
    for &path in LLM_PROXY_PATHS {
        let (host, id, scheme) = if path == "/v1/messages" {
            ("https://api.anthropic.com", "anthropic", XApiKey)
        } else {
            ("https://api.openai.com", "openai", Bearer)
        };
        assert_route(&defaults, path, host, id, scheme);
        assert_route(&legacy, path, "http://legacy.test", "legacy-key", scheme);
    }
    let file_config = serde_json::json!({
        "providers": {
            "compatible": {"upstreamBaseUrl":"https://compat.test/", "credentialId":"compat-file-key"},
            "anthropic": {"upstreamBaseUrl":"https://file.anthropic.test", "credentialId":"anth-file-key"},
            "openai": {"upstreamBaseUrl":"https://file.openai.test", "credentialId":"openai-file-key"}
        },
        "routes": {
            "/special": {"provider":"compatible"},
            "/file-only": {"provider":"compatible"}
        }
    });
    std::fs::write(
        dir.path().join("broker-routes.json"),
        file_config.to_string(),
    )
    .unwrap();
    let file = load(&legacy_params).unwrap();
    assert_route(
        &file,
        "/special",
        "https://compat.test",
        "compat-file-key",
        Bearer,
    );
    assert_route(
        &file,
        "/providers/anthropic/v1/messages",
        "https://file.anthropic.test",
        "anth-file-key",
        XApiKey,
    );

    let inline = serde_json::json!({
        "routes": {
            "/special": {"upstreamBaseUrl":"https://inline.test", "credentialId":"inline-key", "authScheme":"x-api-key"},
            "/from-file-provider": {"provider":"compatible"},
            "/v1/messages": {"provider":"anthropic"}
        }
    }).to_string();
    let result = load(&[
        legacy_params[0],
        legacy_params[1],
        ("KARYON_BROKER_ROUTES_JSON", &inline),
        ("KARYON_ANTHROPIC_UPSTREAM", "https://env.anthropic.test"),
        ("KARYON_OPENAI_UPSTREAM", "https://env.openai.test"),
        ("KARYON_OPENAI_CREDENTIAL", "env-openai-key"),
    ])
    .unwrap();
    assert_route(
        &result,
        "/special",
        "https://inline.test",
        "inline-key",
        XApiKey,
    );
    for path in [
        "/file-only",
        "/from-file-provider",
        "/providers/compatible/v1/rerank",
    ] {
        assert_route(
            &result,
            path,
            "https://compat.test",
            "compat-file-key",
            Bearer,
        );
    }
    for path in ["/v1/messages", "/providers/anthropic/v1/messages"] {
        assert_route(
            &result,
            path,
            "https://env.anthropic.test",
            "anth-file-key",
            XApiKey,
        );
    }
    for path in [
        "/v1/responses",
        "/v1/chat/completions",
        "/v1/embeddings",
        "/v1/rerank",
        "/providers/openai/v1/responses",
    ] {
        assert_route(
            &result,
            path,
            "https://env.openai.test",
            "env-openai-key",
            Bearer,
        );
    }

    let selected = dir.path().join("selected.json");
    std::fs::write(&selected, "{}").unwrap();
    let selected_config =
        load(&[("KARYON_BROKER_ROUTES_FILE", selected.to_str().unwrap())]).unwrap();
    assert!(selected_config.resolve_route("/file-only").is_none());
    std::fs::write(&selected, "malformed").unwrap();
    assert!(load(&[("KARYON_BROKER_ROUTES_FILE", selected.to_str().unwrap())]).is_err());
    std::fs::remove_file(&selected).unwrap();
    assert!(load(&[("KARYON_BROKER_ROUTES_FILE", selected.to_str().unwrap())]).is_err());
    assert!(load(&[("KARYON_BROKER_ROUTES_JSON", "malformed")]).is_err());
    for var in [
        "KARYON_LLM_UPSTREAM",
        "KARYON_OPENAI_UPSTREAM",
        "KARYON_ANTHROPIC_UPSTREAM",
    ] {
        assert!(load(&[(var, "bad-url")]).is_err(), "{var}");
    }
}

#[test]
fn route_config_rejects_invalid_destinations_references_and_unsafe_headers() {
    use serde_json::json;
    let route = json!({"upstreamBaseUrl":"https://mock.test", "credentialId":"mock-key"});
    for raw in [
        json!({"providers":{"bad/name":route}}),
        json!({"providers":{"..":route}}),
        json!({"providers":{"":route}}),
        json!({"routes":{"relative":route}}),
        json!({"routes":{"/v1/../admin":route}}),
        json!({"routes":{"/special":{"provider":"missing"}}}),
        json!({"routes":{"/special":{"upstreamBaseUrl":"https://", "credentialId":"key"}}}),
        json!({"routes":{"/special":{"upstreamBaseUrl":"file:///tmp/data", "credentialId":"key"}}}),
        json!({"routes":{"/special":{"upstreamBaseUrl":"https://mock.test", "credentialId":""}}}),
    ] {
        assert!(
            BrokerProxyConfig::from_json_str(&raw.to_string()).is_err(),
            "{raw}"
        );
    }
    for header in [
        "Authorization",
        "X-API-Key",
        "proxy-authorization",
        "cookie",
        "HOST",
        "content-length",
        "transfer-encoding",
        "X-Karyon-Internal",
        "bad name",
    ] {
        let mut unsafe_route = route.clone();
        unsafe_route["extraHeaders"] = json!({(header): "untrusted"});
        let config = json!({"providers":{"mock":unsafe_route}});
        assert!(
            BrokerProxyConfig::from_json_str(&config.to_string()).is_err(),
            "{header}"
        );
    }
}

#[tokio::test]
async fn broker_rejects_copied_parent_token_sent_from_child_capsule_relay() {
    let h = TestBrokerHarness::start(1_000_000).await;
    let parent_tok = h.mint_token("cap_parent", Epoch(1));

    // Review Focus #1: Child copies parent's raw kry_cap_ token and submits it through
    // cap_child's dedicated listener -> MUST return 403 Forbidden with ZERO upstream dispatches!
    let resp = h
        .post_via_capsule_listener(
            "cap_child",
            &parent_tok,
            "/v1/messages",
            serde_json::json!({ "model": "claude-sonnet-5-5", "stream": true }),
            Some(50_000),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        h.upstreams["upstream-key"]
            .state
            .requests
            .lock()
            .await
            .is_empty()
    );

    // Stale Epoch token on parent's own listener MUST also return 403 with 0 upstream dispatches
    let stale_tok = h.mint_token("cap_parent", Epoch(2));
    let stale_resp = h
        .post_via_capsule_listener(
            "cap_parent",
            &stale_tok,
            "/v1/messages",
            serde_json::json!({ "model": "claude-sonnet-5-5" }),
            Some(50_000),
        )
        .await;
    assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    assert!(
        h.upstreams["upstream-key"]
            .state
            .requests
            .lock()
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn llm_proxy_meters_split_chunk_anthropic_cumulative_openai_routes_and_holds_dropped_stream()
{
    let h = TestBrokerHarness::start(1_000_000).await;
    let parent_tok = h.mint_token("cap_parent", Epoch(1));
    let catalog = PricingCatalog::default_catalog();

    // 1. Anthropic /v1/messages SSE with split chunks & repeated cumulative message_delta
    let upstream = &h.upstreams["upstream-key"].state;
    *upstream.mode.lock().await = MockUpstreamMode::AnthropicCumulativeSse;
    let resp = h
        .post_via_capsule_listener(
            "cap_parent",
            &parent_tok,
            "/v1/messages",
            serde_json::json!({ "model": "claude-sonnet-5-5", "stream": true }),
            Some(100_000),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body_text = resp.text().await.expect("read sse body");
    assert!(body_text.contains("message_stop"));

    // Verify guest token was stripped and host-only vault key was injected on outbound leg
    {
        let seen = upstream.requests.lock().await;
        let hdrs = &seen[0].1;
        assert_eq!(hdrs["x-api-key"], "sk-host-only-real-upstream-secret");
        assert!(
            hdrs.values()
                .all(|v| !v.to_str().unwrap().contains("kry_cap_")),
            "guest kry_cap_ token leaked to upstream"
        );
    }

    // Expected Anthropic cost: input=1000 ($3/M = 3000 micro), cached=500 ($0.3/M = 150 micro),
    // cumulative output=100 (NOT 10+40+100=150!) ($15/M = 1500 micro) => total = 4650 micro-USD
    let expected_anthropic =
        catalog.estimate_micro_usd("claude-sonnet-5-5", &TokenUsage::new(1000, 500, 100));
    assert_eq!(expected_anthropic, 4_650);
    let pool_after_anth = h
        .engine
        .get_budget_pool_state(&h.pool_id)
        .expect("pool")
        .expect("exists");
    assert_eq!(pool_after_anth.spent_micro_usd, expected_anthropic);
    assert_eq!(pool_after_anth.held_micro_usd, 0);

    // 2. OpenAI /v1/responses SSE (cached_tokens subtracted from prompt/input so no double charge)
    *upstream.mode.lock().await = MockUpstreamMode::OpenAiResponsesSse;
    let resp2 = h
        .post_via_capsule_listener(
            "cap_parent",
            &parent_tok,
            "/v1/responses",
            serde_json::json!({ "model": "gpt-5", "stream": true }),
            Some(100_000),
        )
        .await;
    assert_eq!(resp2.status(), StatusCode::OK);
    let _ = resp2.text().await.expect("read openai sse");
    let expected_openai = catalog.estimate_micro_usd("gpt-5", &TokenUsage::new(1600, 400, 500));
    let pool_after_oai = h
        .engine
        .get_budget_pool_state(&h.pool_id)
        .expect("pool")
        .expect("exists");
    assert_eq!(
        pool_after_oai.spent_micro_usd,
        expected_anthropic + expected_openai
    );
    assert_eq!(pool_after_oai.held_micro_usd, 0);

    // 3. Remaining required routes: /v1/chat/completions, /v1/embeddings, /v1/rerank
    *upstream.mode.lock().await = MockUpstreamMode::NonStreamingJson;
    for path in ["/v1/chat/completions", "/v1/embeddings", "/v1/rerank"] {
        let r = h
            .post_via_capsule_listener(
                "cap_parent",
                &parent_tok,
                path,
                serde_json::json!({ "model": "gpt-5", "input": "hello" }),
                Some(50_000),
            )
            .await;
        assert_eq!(r.status(), StatusCode::OK, "route {path} failed");
        let _ = r.text().await.expect("read json");
    }
    let pool_before_drop = h
        .engine
        .get_budget_pool_state(&h.pool_id)
        .expect("pool")
        .expect("exists");
    assert_eq!(pool_before_drop.held_micro_usd, 0);

    // 4. Mid-stream upstream drop without usage -> reservation MUST remain HELD (ADR-0009)!
    *upstream.mode.lock().await = MockUpstreamMode::DropMidStreamWithoutUsage;
    let drop_resp = h
        .post_via_capsule_listener(
            "cap_parent",
            &parent_tok,
            "/v1/messages",
            serde_json::json!({ "model": "claude-sonnet-5-5", "stream": true }),
            Some(250_000),
        )
        .await;
    assert_eq!(drop_resp.status(), StatusCode::OK);
    let drop_read = drop_resp.text().await;
    assert!(drop_read.is_err(), "expected broken stream read error");
    // Give background stream task a brief tick to exit its loop cleanly
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let pool_after_drop = h
        .engine
        .get_budget_pool_state(&h.pool_id)
        .expect("pool")
        .expect("exists");
    assert_eq!(pool_after_drop.held_micro_usd, 250_000);
    assert_eq!(
        pool_after_drop.spent_micro_usd,
        pool_before_drop.spent_micro_usd
    );
}

#[tokio::test]
async fn usage_settlement_failure_preserves_hold_and_reaches_the_client() {
    let h = TestBrokerHarness::start(1_000_000).await;
    let token = h.mint_token("cap_parent", Epoch(1));
    let db = rusqlite::Connection::open(h._tmp.path().join("control.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_settlement BEFORE UPDATE ON budget_reservations
         BEGIN SELECT RAISE(ABORT, 'test settlement failure'); END;",
    )
    .unwrap();

    let upstream = &h.upstreams["upstream-key"].state;
    *upstream.mode.lock().await = MockUpstreamMode::NonStreamingJson;
    let json = h
        .post_via_capsule_listener(
            "cap_parent",
            &token,
            "/v1/chat/completions",
            serde_json::json!({"model":"gpt-5", "input":"hello"}),
            Some(100_000),
        )
        .await;
    assert_eq!(json.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        json.text()
            .await
            .unwrap()
            .contains("settlement_unconfirmed")
    );

    *upstream.mode.lock().await = MockUpstreamMode::AnthropicCumulativeSse;
    let stream = h
        .post_via_capsule_listener(
            "cap_parent",
            &token,
            "/v1/messages",
            serde_json::json!({"model":"claude-sonnet-5-5", "stream":true}),
            Some(100_000),
        )
        .await;
    assert!(stream.bytes().await.is_err());
    let pool = h.engine.get_budget_pool_state(&h.pool_id).unwrap().unwrap();
    assert_eq!(pool.spent_micro_usd, 0);
    assert_eq!(pool.held_micro_usd, 200_000);
}

#[test]
fn sse_meter_handles_both_incremental_deltas_and_cumulative_without_double_counting() {
    let mut delta_meter = SseUsageMeter::new(Some("gpt-5".into()));
    let chunks = [
        b"data: {\"type\":\"usage_delta\",\"usage\":{\"input_tokens\":100,".as_slice(),
        b"\"output_tokens\":25}}\n\ndata: {\"usage_delta\":{\"output_tokens\":35}}\n\n".as_slice(),
    ];
    for c in chunks {
        delta_meter.feed_chunk(c);
    }
    delta_meter.finish();
    assert_eq!(
        delta_meter.current_usage(),
        Some(TokenUsage::new(100, 0, 60))
    );

    let mut cum_meter = SseUsageMeter::new(None);
    cum_meter.feed_chunk(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":400,\"output_tokens\":5}}}\n\n",
    );
    cum_meter.feed_chunk(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":20}}\n\n");
    cum_meter.feed_chunk(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":75}}\n\n");
    cum_meter.finish();
    assert_eq!(cum_meter.current_usage(), Some(TokenUsage::new(400, 0, 75)));
}

#[test]
fn connect_proxy_fails_closed_before_policy_sync_and_blocks_private_or_imds_ips() {
    let policy = SecurityPolicy::with_egress(&["preset:package-registries", "*.example.org:8443"]);

    // Fails closed before policy sync even for a valid public IP
    assert_eq!(
        validate_connect_destination(
            "crates.io:443",
            &policy,
            &["1.1.1.1".parse().unwrap()],
            false
        ),
        Err(EgressDenyReason::PolicyNotSynced)
    );

    // Blocks IMDS, RFC1918, loopback, CGNAT, ULA IPv6, and IPv4-mapped IPv6
    for forbidden in [
        "169.254.169.254",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",
        "100.64.0.10",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
    ] {
        let ip: IpAddr = forbidden.parse().unwrap();
        let res = validate_connect_destination("crates.io:443", &policy, &[ip], true);
        assert!(
            matches!(res, Err(EgressDenyReason::ForbiddenIp { .. })),
            "IP {forbidden} MUST be blocked, got {res:?}"
        );
    }

    // Blocks DNS rebinding where one IP is public and a second IP is IMDS
    assert!(matches!(
        validate_connect_destination(
            "crates.io:443",
            &policy,
            &[
                "108.138.1.1".parse().unwrap(),
                "169.254.169.254".parse().unwrap()
            ],
            true
        ),
        Err(EgressDenyReason::ForbiddenIp { .. })
    ));

    // Blocks disallowed host and disallowed port
    assert!(matches!(
        validate_connect_destination("evil.com:443", &policy, &["1.1.1.1".parse().unwrap()], true),
        Err(EgressDenyReason::HostNotAllowed(_))
    ));
    assert!(matches!(
        validate_connect_destination(
            "crates.io:80",
            &policy,
            &["108.138.1.1".parse().unwrap()],
            true
        ),
        Err(EgressDenyReason::PortNotAllowed(80))
    ));

    // Allows pinned public IP on allowed preset host and wildcard host:port
    assert_eq!(
        validate_connect_destination(
            "crates.io:443",
            &policy,
            &["108.138.1.1".parse().unwrap()],
            true
        ),
        Ok("108.138.1.1:443".parse().unwrap())
    );
    assert_eq!(
        validate_connect_destination(
            "sub.example.org:8443",
            &policy,
            &["93.184.216.34".parse().unwrap()],
            true
        ),
        Ok("93.184.216.34:8443".parse().unwrap())
    );
}

struct MockDns(HashMap<String, Vec<IpAddr>>);

#[async_trait]
impl DnsResolver for MockDns {
    async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        Ok(self.0.get(host).cloned().unwrap_or_default())
    }
}

struct LoopbackRedirectDialer {
    target_echo_addr: SocketAddr,
    observed_pinned: Arc<Mutex<Vec<SocketAddr>>>,
}

#[async_trait]
impl ConnectDialer for LoopbackRedirectDialer {
    async fn connect(&self, pinned_addr: SocketAddr) -> Result<TcpStream, std::io::Error> {
        self.observed_pinned.lock().await.push(pinned_addr);
        TcpStream::connect(self.target_echo_addr).await
    }
}

#[tokio::test]
async fn live_connect_proxy_enforces_policy_sync_ssrf_and_pins_resolved_ip() {
    // Local echo server representing the remote endpoint reached through the pinned dialer
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_listener.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let mut dns_map = HashMap::new();
    dns_map.insert("crates.io".to_owned(), vec!["108.138.1.1".parse().unwrap()]);
    dns_map.insert(
        "pypi.org".to_owned(),
        vec!["169.254.169.254".parse().unwrap()],
    );

    let observed_pinned = Arc::new(Mutex::new(Vec::new()));
    let proxy = EgressConnectProxy::start(
        SecurityPolicy::with_egress(&["preset:package-registries"]),
        false, // initially NOT synced -> must fail closed!
        Arc::new(MockDns(dns_map)),
        Arc::new(LoopbackRedirectDialer {
            target_echo_addr: echo_addr,
            observed_pinned: observed_pinned.clone(),
        }),
    )
    .await
    .expect("start connect proxy");

    // 1. Before policy sync -> 503 Service Unavailable, 0 dials
    let mut c1 = TcpStream::connect(proxy.local_addr())
        .await
        .expect("connect");
    c1.write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .expect("write");
    let mut resp1 = vec![0u8; 256];
    let n1 = c1.read(&mut resp1).await.expect("read");
    assert!(
        String::from_utf8_lossy(&resp1[..n1]).starts_with("HTTP/1.1 503"),
        "expected 503 before policy sync, got {}",
        String::from_utf8_lossy(&resp1[..n1])
    );
    assert!(observed_pinned.lock().await.is_empty());

    // 2. Sync policy -> IMDS resolution for pypi.org MUST return 403 Forbidden, 0 dials
    proxy.set_policy_ready(true);
    let mut c2 = TcpStream::connect(proxy.local_addr())
        .await
        .expect("connect");
    c2.write_all(b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n")
        .await
        .expect("write");
    let mut resp2 = vec![0u8; 256];
    let n2 = c2.read(&mut resp2).await.expect("read");
    assert!(
        String::from_utf8_lossy(&resp2[..n2]).starts_with("HTTP/1.1 403"),
        "expected 403 for IMDS IP, got {}",
        String::from_utf8_lossy(&resp2[..n2])
    );
    assert!(observed_pinned.lock().await.is_empty());

    // 3. Allowed crates.io -> 200 Connection Established, dialed exact pinned 108.138.1.1:443, tunnel echoes
    let mut c3 = TcpStream::connect(proxy.local_addr())
        .await
        .expect("connect");
    c3.write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .expect("write");
    let mut resp3 = vec![0u8; 128];
    let n3 = c3.read(&mut resp3).await.expect("read");
    assert!(
        String::from_utf8_lossy(&resp3[..n3]).starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got {}",
        String::from_utf8_lossy(&resp3[..n3])
    );
    c3.write_all(b"hello-pinned-tunnel").await.expect("send");
    let mut echoed = vec![0u8; 64];
    let ne = c3.read(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed[..ne], b"hello-pinned-tunnel");
    assert_eq!(
        *observed_pinned.lock().await,
        vec!["108.138.1.1:443".parse::<SocketAddr>().unwrap()]
    );

    echo_task.abort();
}
