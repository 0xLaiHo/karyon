//! Real guest UDS requests, a host-only credential resolver and a TLS MCP endpoint.
#![cfg(unix)]

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use karyon_hub::{
    ApprovalBridgeSink, CapsuleHubRegistry, HubError, UpstreamMcpRegistry, UpstreamMcpServerConfig,
    git_proxy::now_ms, send_uds_http_request,
};
use karyon_schema::{
    ApprovalRequest, ApprovalStatus, CapabilityGrant, CapabilityPolicy, CapsuleId, Epoch,
    GrantScope, Namespace,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const SECRET: &str = "host_only_9f04a7";
const EPOCH: Epoch = Epoch(7);

fn basic() -> String {
    STANDARD.encode(format!("bot:{SECRET}"))
}

struct Https(TcpListener, TlsAcceptor);

impl axum::serve::Listener for Https {
    type Io = tokio_rustls::server::TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (socket, addr) = self.0.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            if let Ok(tls) = self.1.accept(socket).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

async fn upstream(
    State(count): State<Arc<AtomicUsize>>,
    uri: Uri,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    count.fetch_add(1, SeqCst);
    let (key, auth) = match uri.path() {
        "/prom" => ("authorization", format!("Bearer {SECRET}")),
        "/alerts" => ("x-api-key", SECRET.to_owned()),
        "/basic" => ("authorization", format!("Basic {}", basic())),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    if headers.get(key).is_none_or(|v| v != auth.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let name = req["params"]["name"].as_str().unwrap();
    assert_eq!(
        req,
        rpc(name),
        "only the unprefixed tool and its arguments should cross the boundary"
    );
    let echo = format!("auth={auth} raw={SECRET} b64={}", STANDARD.encode(SECRET));
    let ok = json!({"jsonrpc":"2.0", "id":req["id"], "result":{"tool":name, "echo":echo}});
    match name {
        "redirect" => (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, "/prom")]).into_response(),
        "unavailable" => (StatusCode::BAD_GATEWAY, echo).into_response(),
        "error" => Json(json!({
            "jsonrpc":"2.0", "id":req["id"],
            "error":{"code":-32001, "message":echo, "data":{"details":[echo]}}
        })).into_response(),
        "stream" => (
            [(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")],
            format!(": keepalive\r\n\r\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"progress\"}}\r\n\r\ndata: {ok}\r\n\r\n"),
        ).into_response(),
        "read" | "write" | "strict" => Json(ok).into_response(),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

#[derive(Default)]
struct Sink(Mutex<Vec<ApprovalRequest>>);

impl ApprovalBridgeSink for Sink {
    fn on_approval_parked(&self, approval: &ApprovalRequest) {
        self.0.lock().unwrap().push(approval.clone());
    }
}

fn policy() -> CapabilityPolicy {
    CapabilityPolicy {
        pre_mounted: vec!["mcp:alerts.read".into()],
        on_demand: vec!["mcp:prom.*".into(), "mcp:basic.*".into()],
        approval_required: vec!["mcp:prom.strict".into()],
    }
}

fn rpc(name: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":42, "method":"tools/call", "params":{
        "name":name, "arguments":{"query":"rate(failures[5m])"}
    }})
}

async fn post(sock: &Path, body: Value, expected: u16) -> Value {
    let (status, _, response) = send_uds_http_request(
        sock,
        "POST",
        "/v1/mcp",
        &[("Authorization", "Bearer untrusted-guest")],
        &serde_json::to_vec(&body).unwrap(),
    )
    .await
    .unwrap();
    let text = std::str::from_utf8(&response).unwrap();
    for secret in [SECRET.to_owned(), basic(), STANDARD.encode(SECRET)] {
        assert!(!text.contains(&secret), "guest received a host credential");
    }
    assert_eq!(status, expected, "{text}");
    let reply: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(reply["jsonrpc"], "2.0");
    assert_eq!(reply["id"], body["id"]);
    reply
}

struct Fixture {
    tmp: tempfile::TempDir,
    base: String,
    hub: CapsuleHubRegistry,
    sock: PathBuf,
    count: Arc<AtomicUsize>,
    sink: Arc<Sink>,
}

impl Fixture {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        std::fs::write(tmp.path().join("ca.pem"), tls.cert.pem()).unwrap();
        std::fs::write(tmp.path().join("ca.der"), tls.cert.der()).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![tls.cert.der().clone()],
                PrivatePkcs8KeyDer::from(tls.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let https = Https(listener, TlsAcceptor::from(Arc::new(config)));
        let count = Arc::new(AtomicUsize::new(0));
        let router = axum::Router::new()
            .fallback(upstream)
            .with_state(count.clone());
        tokio::spawn(async move { axum::serve(https, router).await.unwrap() });

        let hub = CapsuleHubRegistry::new(tmp.path().join("hub"))
            .unwrap()
            .with_upstream_mcp(UpstreamMcpRegistry::new());
        let sock = hub
            .stage_capsule_hub_with_policy(
                CapsuleId::new("parent"),
                Namespace::new("team"),
                EPOCH,
                true,
                policy(),
            )
            .await
            .unwrap();
        let sink = Arc::new(Sink::default());
        hub.set_approval_sink(sink.clone());
        hub.set_mcp_secret_resolver(Arc::new(|ns: &Namespace, id: &str| {
            Ok((ns.0 == "team" && id == "vault-ref").then(|| SECRET.to_owned()))
        }));
        for (server, auth) in [
            ("prom", json!({"kind":"bearer"})),
            ("alerts", json!({"kind":"header","name":"X-API-Key"})),
            ("basic", json!({"kind":"basic","username":"bot"})),
        ] {
            let ca = if server == "alerts" {
                "ca.der"
            } else {
                "ca.pem"
            };
            hub.register_upstream_mcp(
                serde_json::from_value(json!({
                    "name":server, "url":format!("{base}/{server}"),
                    "vaultCredentialId":"vault-ref", "authScheme":auth,
                    "caCertPath":tmp.path().join(ca), "allowPrivateNetwork":true,
                    "tools":[
                        {"name":"read","mode":"on_demand","description":"Read metrics"},
                        {"name":"write"},
                        {"name":"strict","mode":"on_demand"},
                        {"name":"redirect","mode":"on_demand"},
                        {"name":"unavailable","mode":"on_demand"},
                        {"name":"stream","mode":"on_demand"},
                        {"name":"error","mode":"on_demand"}
                    ]
                }))
                .unwrap(),
            )
            .unwrap();
        }
        Self {
            tmp,
            base,
            hub,
            sock,
            count,
            sink,
        }
    }
}

#[tokio::test]
async fn discovery_and_calls_share_policy_and_scrub_all_auth_schemes() {
    let f = Fixture::new().await;
    let list = post(
        &f.sock,
        json!({"jsonrpc":"2.0","id":"discovery","method":"tools/list"}),
        200,
    )
    .await;
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 2 + 7 + 7 + 1);
    for name in [
        "karyon.capabilities.list",
        "karyon.capabilities.activate",
        "prom.read",
        "prom.write",
        "alerts.read",
    ] {
        assert!(names.contains(&name));
    }
    for name in [
        "unknown.read",
        "prom.unlisted",
        "alerts.write",
        "alerts.strict",
    ] {
        assert!(!names.contains(&name));
        assert_eq!(post(&f.sock, rpc(name), 403).await["error"]["code"], -32003);
    }
    assert_eq!(f.count.load(SeqCst), 0);
    for name in ["prom.read", "alerts.read", "basic.read", "prom.stream"] {
        let result = post(&f.sock, rpc(name), 200).await;
        assert_eq!(result["result"]["tool"], name.split_once('.').unwrap().1);
        assert!(result["result"]["echo"].as_str().unwrap().contains("auth="));
    }
    let err = post(&f.sock, rpc("basic.error"), 200).await;
    assert_eq!(err["error"]["code"], -32001);
    assert!(err["error"]["data"]["details"][0].is_string());
    assert!(f.sink.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn scoped_grants_respect_epoch_revocation_and_fork_isolation() {
    let f = Fixture::new().await;
    let strict = post(&f.sock, rpc("prom.strict"), 202).await;
    assert_eq!(strict["result"]["capabilityId"], "mcp:prom.strict");
    let pending = post(&f.sock, rpc("prom.write"), 202).await;
    assert_eq!(pending["result"]["status"], "PENDING_APPROVAL");
    let approval = f.sink.0.lock().unwrap().last().unwrap().clone();
    assert_eq!(approval.status, ApprovalStatus::Pending);
    assert_eq!(approval.approval_id, pending["result"]["approvalId"]);
    assert_eq!(approval.capability_id, "mcp:prom.write");
    assert_eq!(
        approval.scope,
        GrantScope::Generic {
            resource: "prom.write".into(),
            actions: vec!["tools/call".into()]
        }
    );
    for (id, epoch, resource, action) in [
        ("stale", Epoch(6), "prom.write", "tools/call"),
        ("wrong-tool", EPOCH, "prom.read", "tools/call"),
        ("wrong-action", EPOCH, "prom.write", "tools/list"),
    ] {
        f.hub.issue_grant(CapabilityGrant {
            grant_id: id.into(),
            capsule_id: approval.capsule_id.clone(),
            namespace: approval.namespace.clone(),
            capability_id: approval.capability_id.clone(),
            scope: GrantScope::Generic {
                resource: resource.into(),
                actions: vec![action.into()],
            },
            epoch,
            created_at_ms: now_ms(),
            expires_at_ms: None,
            revoked: false,
        });
    }
    post(&f.sock, rpc("prom.write"), 202).await;
    assert_eq!(f.count.load(SeqCst), 0);
    let grant = f
        .hub
        .grants()
        .approve_request(&approval.approval_id, None, now_ms())
        .unwrap();
    assert_eq!(
        post(&f.sock, rpc("prom.write"), 200).await["result"]["tool"],
        "write"
    );

    let child = f
        .hub
        .stage_capsule_hub_with_policy(
            CapsuleId::new("child"),
            approval.namespace.clone(),
            EPOCH,
            true,
            policy(),
        )
        .await
        .unwrap();
    let child_reply = post(&child, rpc("prom.write"), 202).await;
    assert_ne!(child_reply["result"]["approvalId"], approval.approval_id);
    assert_eq!(
        f.sink.0.lock().unwrap().last().unwrap().capsule_id,
        CapsuleId::new("child")
    );
    assert!(f.hub.grants().revoke_grant(&grant.grant_id));
    post(&f.sock, rpc("prom.write"), 202).await;
    assert_eq!(f.count.load(SeqCst), 1);
}

#[test]
fn registration_blocks_unsafe_endpoints_even_with_private_opt_in() {
    for (url, private) in [
        ("http://127.0.0.1/mcp", true),
        ("https://127.0.0.1/mcp", false),
        ("https://10.0.0.1/mcp", false),
        ("https://user:password@127.0.0.1/mcp", true),
        ("https://169.254.169.254/latest/meta-data", true),
        ("https://[::ffff:169.254.169.254]/mcp", true),
        ("https://[fe80::1]/mcp", true),
    ] {
        let config: UpstreamMcpServerConfig = serde_json::from_value(json!({
            "name":"remote", "url":url, "allowPrivateNetwork":private
        }))
        .unwrap();
        assert!(
            UpstreamMcpRegistry::new().register(config).is_err(),
            "{url}"
        );
    }
}

#[tokio::test]
async fn redirects_and_transport_or_vault_errors_are_not_relayed() {
    let f = Fixture::new().await;
    post(&f.sock, rpc("prom.redirect"), 502).await;
    assert_eq!(f.count.load(SeqCst), 1, "redirect followed");
    post(&f.sock, rpc("prom.unavailable"), 502).await;
    f.hub
        .set_mcp_secret_resolver(Arc::new(|_: &Namespace, _: &str| {
            Err(HubError::Storage(format!("Vault diagnostic {SECRET}")))
        }));
    post(&f.sock, rpc("prom.read"), 502).await;
    assert_eq!(f.count.load(SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "local TLS and UDS latency probe; run in release mode"]
async fn mcp_p95_proxy_overhead() {
    let f = Fixture::new().await;
    let ca = std::fs::read(f.tmp.path().join("ca.pem")).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .build()
        .unwrap();
    let url = format!("{}/prom", f.base);
    let direct = || async {
        let reply: Value = client
            .post(&url)
            .bearer_auth(SECRET)
            .json(&rpc("read"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reply["result"]["tool"], "read");
    };
    direct().await;
    post(&f.sock, rpc("prom.read"), 200).await;
    let mut baseline = Vec::new();
    let mut https = Vec::new();
    let mut proxy = Vec::new();
    let mut overhead = Vec::new();
    for _ in 0..100 {
        let start = Instant::now();
        post(&f.sock, rpc("karyon.capabilities.list"), 200).await;
        baseline.push(start.elapsed().as_secs_f64() * 1000.0);
        let start = Instant::now();
        direct().await;
        let direct_ms = start.elapsed().as_secs_f64() * 1000.0;
        https.push(direct_ms);
        let start = Instant::now();
        post(&f.sock, rpc("prom.read"), 200).await;
        let proxy_ms = start.elapsed().as_secs_f64() * 1000.0;
        proxy.push(proxy_ms);
        overhead.push(proxy_ms - direct_ms);
    }
    fn p95(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(f64::total_cmp);
        samples[94]
    }
    let overhead = p95(overhead);
    println!(
        "MCP p95 (100 pairs) UDS builtin {:.3} ms, direct TLS {:.3} ms, proxied {:.3} ms, overhead {overhead:.3} ms",
        p95(baseline),
        p95(https),
        p95(proxy)
    );
    if !cfg!(debug_assertions) {
        assert!(overhead <= 5.0, "p95 overhead {overhead} ms");
    }
}
