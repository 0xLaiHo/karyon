//! Real Git RPCs over TLS. The test server owns a bare repository distinct from
//! the client's checkout and the guard's object cache.
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use karyon_hub::git_proxy::now_ms;
use karyon_hub::{
    CapsuleHubServer, GitHttpAuthScheme, GitObjectFormat, GitOperationStatus, GitRemoteConfig,
    GitRemoteFault, GitSmartHttpGuard, GitUpstreamTarget, GrantManager, HubError,
    InMemoryLayerMounter, encode_receive_pack_request, parse_info_refs_advertisement,
    run_git_ls_remote,
};
use karyon_schema::{CapsuleId, Epoch, GitGrantScope, GrantScope, Namespace, OperationId};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const SECRET: &str = "test-vault-only-password-9001";
const REPO: &str = "corp-app";
const FIX: &str = "refs/heads/karyon-fix/cve-1";
const ZERO: &str = "0000000000000000000000000000000000000000";
const RECEIVE: &str = "git-receive-pack";
const UPLOAD: &str = "git-upload-pack";

fn basic_token() -> String {
    STANDARD.encode(format!("x-access-token:{SECRET}"))
}

fn assert_public(data: &[u8]) {
    for value in [SECRET, basic_token().as_str()] {
        assert!(!data.windows(value.len()).any(|s| s == value.as_bytes()));
    }
}

fn git(dir: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.org"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("no-user-config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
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

struct Upstream {
    bare: PathBuf,
    requests: AtomicUsize,
    pushes: AtomicUsize,
    fetches: AtomicUsize,
}

fn pkt(line: &str) -> String {
    format!("{:04x}{line}", line.len() + 4)
}

#[test]
fn sha256_advertisement_requires_flush_and_preserves_unpeeled_tag() {
    let tip = "ab".repeat(32);
    let tag = "cd".repeat(32);
    let ad = [
        pkt("# service=git-receive-pack\n"),
        "0000".into(),
        pkt(&format!(
            "{tip} {FIX}\0report-status object-format=sha256\n"
        )),
        pkt(&format!("{tag} refs/tags/v1\n")),
        pkt(&format!("{tip} refs/tags/v1^{{}}\n")),
        "0000".into(),
    ]
    .concat();
    let refs = parse_info_refs_advertisement(ad.as_bytes(), GitObjectFormat::Sha256).unwrap();
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[FIX], tip);
    assert_eq!(refs["refs/tags/v1"], tag);
    let truncated = &ad.as_bytes()[..ad.len() - 4];
    assert!(parse_info_refs_advertisement(truncated, GitObjectFormat::Sha256).is_err());
}

async fn smart_http(
    State(remote): State<Arc<Upstream>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    remote.requests.fetch_add(1, SeqCst);
    let (route, endpoint) = uri.path().trim_start_matches('/').split_once('/').unwrap();
    let auth = if route == "bearer" {
        format!("Bearer {SECRET}")
    } else {
        format!("Basic {}", basic_token())
    };
    if headers
        .get(header::AUTHORIZATION)
        .is_none_or(|v| v != auth.as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if route == "redirect" {
        return (
            StatusCode::FOUND,
            [(
                header::LOCATION,
                "/app.git/info/refs?service=git-receive-pack",
            )],
        )
            .into_response();
    }
    let echo = format!("denied {SECRET} {}", basic_token());
    if route == "error" || (route == "post-error" && method == Method::POST) {
        return (StatusCode::BAD_GATEWAY, echo).into_response();
    }
    let advertise = method == Method::GET && endpoint == "info/refs";
    let service = if advertise {
        uri.query().unwrap().strip_prefix("service=").unwrap()
    } else {
        assert_eq!(method, Method::POST);
        assert_eq!(
            headers[header::CONTENT_TYPE],
            format!("application/x-{endpoint}-request")
        );
        endpoint
    };
    assert!(matches!(service, RECEIVE | UPLOAD));
    let kind = if advertise { "advertisement" } else { "result" };
    let content_type = format!("application/x-{service}-{kind}");
    if service == RECEIVE {
        assert_eq!(headers[header::ACCEPT], content_type);
    }
    let mut response = Vec::new();
    let mut args = vec![&service[4..], "--stateless-rpc"];
    if advertise {
        response.extend(pkt(&format!("# service={service}\n")).as_bytes());
        response.extend(b"0000");
        args.push("--advertise-refs");
    } else if service == UPLOAD {
        remote.fetches.fetch_add(1, SeqCst);
    } else {
        remote.pushes.fetch_add(1, SeqCst);
    }
    if route == "echo" {
        let line = if advertise {
            format!(
                "{ZERO} capabilities^{{}}\0report-status agent={SECRET} echo={}\n",
                basic_token()
            )
        } else {
            response.extend(pkt("unpack ok\n").as_bytes());
            format!("ng {FIX} {echo}\n")
        };
        response.extend(pkt(&line).as_bytes());
        response.extend(b"0000");
    } else {
        args.push(".");
        let path = if route == "direct.git" {
            remote.bare.with_file_name("direct.git")
        } else {
            remote.bare.clone()
        };
        response.extend(git(&path, &args, &body));
    }
    ([(header::CONTENT_TYPE, content_type)], response).into_response()
}

fn namespace() -> Namespace {
    Namespace::new("org-sales")
}

fn capsule() -> CapsuleId {
    CapsuleId::new("cap-test")
}

fn target(url: String, ca: PathBuf, allow_private_network: bool) -> GitUpstreamTarget {
    let bearer = url.ends_with("/bearer/");
    GitUpstreamTarget::RemoteHttps {
        url,
        vault_credential_id: Some("bot".into()),
        username: None,
        auth_scheme: if bearer {
            GitHttpAuthScheme::Bearer
        } else {
            GitHttpAuthScheme::Basic
        },
        ca_cert_path: Some(ca),
        allow_private_network,
    }
}

struct Fixture {
    guard: Arc<GitSmartHttpGuard>,
    upstream: Arc<Upstream>,
    base: String,
    ca: PathBuf,
    client: PathBuf,
    #[cfg(unix)]
    sock: PathBuf,
    hub: CapsuleHubServer,
    tmp: tempfile::TempDir,
}

impl Fixture {
    async fn new(route: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let client = tmp.path().join("guest");
        git(
            tmp.path(),
            &["init", "--bare", "--object-format=sha1", "app.git"],
            &[],
        );
        git(tmp.path(), &["init", "--object-format=sha1", "guest"], &[]);
        git(&client, &["commit", "--allow-empty", "-m", "base"], &[]);
        let upstream = Arc::new(Upstream {
            bare: tmp.path().join("app.git"),
            requests: AtomicUsize::new(0),
            pushes: AtomicUsize::new(0),
            fetches: AtomicUsize::new(0),
        });
        let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        if route == "der" {
            std::fs::write(tmp.path().join("test.der"), tls.cert.der()).unwrap();
        } else {
            std::fs::write(tmp.path().join("test.pem"), tls.cert.pem()).unwrap();
        }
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
        let router = axum::Router::new()
            .fallback(smart_http)
            .with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(https, router).await.unwrap() });
        Self::attach(tmp, upstream, base, route).await
    }

    async fn attach(
        tmp: tempfile::TempDir,
        upstream: Arc<Upstream>,
        base: String,
        route: &str,
    ) -> Self {
        let client = tmp.path().join("guest");
        let ca = tmp.path().join(if route == "der" {
            "test.der"
        } else {
            "test.pem"
        });
        let grants = Arc::new(GrantManager::new());
        let guard = Arc::new(
            GitSmartHttpGuard::open(&tmp.path().join("git-operations.sqlite"), grants.clone())
                .unwrap(),
        );
        guard.set_secret_resolver(Arc::new(|ns: &Namespace, id: &str| {
            Ok((ns == &namespace() && id == "bot").then(|| SECRET.to_owned()))
        }));
        guard
            .register_upstream(
                REPO.into(),
                GitObjectFormat::Sha1,
                target(format!("{base}/{route}/"), ca.clone(), true),
            )
            .unwrap();
        let hub = CapsuleHubServer::with_components(
            tmp.path().join("hub"),
            grants.clone(),
            Arc::new(InMemoryLayerMounter::default()),
            Some(guard.clone()),
        )
        .unwrap();
        let _sock = hub
            .stage_capsule_hub(capsule(), namespace(), Epoch(1), true)
            .await
            .unwrap();
        let approval = grants
            .request_approval(
                capsule(),
                namespace(),
                "git.push",
                GrantScope::Git(GitGrantScope {
                    repo: REPO.into(),
                    ref_patterns: vec!["refs/heads/karyon-fix/*".into()],
                    allow_force: false,
                    allow_delete: false,
                }),
                now_ms(),
            )
            .unwrap();
        grants
            .approve_request(&approval.approval_id, None, now_ms())
            .unwrap();
        Self {
            guard,
            upstream,
            base,
            ca,
            client,
            #[cfg(unix)]
            sock: _sock,
            hub,
            tmp,
        }
    }

    fn head(&self) -> String {
        String::from_utf8(git(&self.client, &["rev-parse", "HEAD"], &[]))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn pack(&self) -> Vec<u8> {
        git(
            &self.client,
            &["pack-objects", "--stdout", "--revs"],
            b"HEAD\n",
        )
    }

    fn create(&self) -> Vec<u8> {
        encode_receive_pack_request(&[(ZERO, &self.head(), FIX)], &self.pack())
    }

    fn refs(&self) -> std::collections::HashMap<String, String> {
        run_git_ls_remote(&self.upstream.bare).unwrap()
    }

    fn advertise(&self) -> Result<Vec<u8>, HubError> {
        self.guard
            .advertise_receive_pack_refs_for_namespace(&namespace(), REPO)
    }

    // Exercise the actual HTTP status mapping on UDS platforms. Elsewhere
    // check the corresponding guard result without requiring a Unix socket.
    async fn post(&self, op: &str, body: &[u8], expected: u16) -> Vec<u8> {
        #[cfg(unix)]
        let (status, _, reply) = karyon_hub::send_uds_http_request(
            &self.sock,
            "POST",
            &format!("/v1/git/{REPO}/{RECEIVE}"),
            &[("x-karyon-operation-id", op)],
            body,
        )
        .await
        .unwrap();
        #[cfg(not(unix))]
        let (status, reply) = match self.guard.handle_receive_pack(
            &capsule(),
            &namespace(),
            Epoch(1),
            REPO,
            &OperationId::new(op),
            body,
            now_ms(),
        ) {
            Ok(res) => (200, res.raw_reply_pkt),
            Err(e @ HubError::Forbidden(_)) => (403, e.to_string().into_bytes()),
            Err(e @ HubError::RetryPausedUnknown { .. }) => (409, e.to_string().into_bytes()),
            Err(e @ HubError::RemoteOutcomeUnknown { .. }) => (502, e.to_string().into_bytes()),
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert_public(&reply);
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&reply));
        reply
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_free_git_cli_pushes_through_capsule_hub_socket() {
    let f = Fixture::new("app.git").await;
    // Git's HTTP transport needs a TCP URL. Relay bytes without adding any
    // headers or credentials. The per-capsule UDS owns all authorization.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/git/{REPO}", proxy.local_addr().unwrap());
    let sock = f.sock.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy.accept().await {
            let mut hub = tokio::net::UnixStream::connect(&sock).await.unwrap();
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut hub).await;
            });
        }
    });
    let mut guest = Command::new("git");
    guest
        .current_dir(&f.client)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", &f.client)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_TRACE_CURL", "1")
        .args([
            "-c",
            "http.extraHeader=x-karyon-operation-id: cli",
            "push",
            &url,
            &format!("HEAD:{FIX}"),
        ]);
    assert_public(format!("{:?}", guest.get_envs().collect::<Vec<_>>()).as_bytes());
    let output = tokio::process::Command::from(guest).output().await.unwrap();
    assert_public(&output.stdout);
    assert_public(&output.stderr);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(f.refs()[FIX], f.head());
    assert_eq!(f.upstream.pushes.load(SeqCst), 1);
    assert_eq!(f.upstream.fetches.load(SeqCst), 0);
    assert_eq!(
        f.guard
            .get_operation(&namespace(), &OperationId::new("cli"))
            .unwrap()
            .unwrap()
            .status,
        GitOperationStatus::Succeeded
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_and_ancestry_are_checked_before_any_write() {
    let f = Fixture::new("app.git").await;
    let parent = f.head();
    let main = (ZERO, parent.as_str(), "refs/heads/main");
    f.post(
        "main",
        &encode_receive_pack_request(&[main], &f.pack()),
        403,
    )
    .await;
    let mixed = encode_receive_pack_request(&[(ZERO, &parent, FIX), main], &f.pack());
    f.post("mixed", &mixed, 403).await;
    assert!(f.refs().is_empty());
    assert_eq!(f.upstream.pushes.load(SeqCst), 0);

    git(&f.client, &["commit", "--allow-empty", "-m", "tip"], &[]);
    let tip = f.head();
    f.post("create", &f.create(), 200).await;
    assert_eq!(f.refs()[FIX], tip);
    assert_eq!(f.upstream.fetches.load(SeqCst), 0);
    f.post(
        "delete",
        &encode_receive_pack_request(&[(&tip, ZERO, FIX)], &[]),
        403,
    )
    .await;

    // The sibling is a fast-forward of the claimed old OID, but not of
    // the actual upstream tip. Only the authenticated mirror can tell.
    git(
        &f.client,
        &["commit", "--amend", "--allow-empty", "-m", "sibling"],
        &[],
    );
    let forged = encode_receive_pack_request(&[(&parent, &f.head(), FIX)], &f.pack());
    let denial = f.post("forged", &forged, 403).await;
    assert!(String::from_utf8_lossy(&denial).contains("NonFastForwardUpdate"));
    assert_eq!(f.upstream.pushes.load(SeqCst), 1);
    assert_eq!(f.refs()[FIX], tip);
    let fetched = f.upstream.fetches.load(SeqCst);
    assert!(fetched > 0);

    git(&f.client, &["checkout", "--detach", &tip], &[]);
    git(&f.client, &["commit", "--allow-empty", "-m", "ff"], &[]);
    let incremental = git(
        &f.client,
        &["pack-objects", "--stdout", "--revs"],
        format!("HEAD\n^{tip}\n").as_bytes(),
    );
    let ff = encode_receive_pack_request(&[(&tip, &f.head(), FIX)], &incremental);
    f.post("fast-forward", &ff, 200).await;
    assert_eq!(f.refs()[FIX], f.head());
    assert_eq!(f.upstream.fetches.load(SeqCst), fetched);
    assert_eq!(f.upstream.pushes.load(SeqCst), 2);
    for mirror in
        std::fs::read_dir(f.guard.db_path().parent().unwrap().join("git-mirrors")).unwrap()
    {
        assert_public(&std::fs::read(mirror.unwrap().path().join("config")).unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn der_root_authenticates_both_rpc_and_mirror_fetch() {
    let f = Fixture::new("der").await;
    let old = f.head();
    f.post("seed", &f.create(), 200).await;
    assert_eq!(f.refs()[FIX], old);
    git(
        &f.client,
        &["commit", "--allow-empty", "-m", "followup"],
        &[],
    );
    let update = encode_receive_pack_request(&[(&old, &f.head(), FIX)], &f.pack());
    f.post("update", &update, 200).await;
    assert!(f.upstream.fetches.load(SeqCst) > 0);
    assert_eq!(f.refs()[FIX], f.head());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_auth_is_namespaced_and_echoes_are_redacted() {
    let f = Fixture::new("echo").await;
    assert!(f.guard.advertise_receive_pack_refs(REPO).is_err());
    assert_eq!(f.upstream.requests.load(SeqCst), 0);
    assert_public(&f.advertise().unwrap());
    let rejected = f.post("echo", &f.create(), 200).await;
    assert!(String::from_utf8_lossy(&rejected).contains(&format!("ng {FIX}")));
    let status = f
        .guard
        .get_operation(&namespace(), &OperationId::new("echo"))
        .unwrap()
        .unwrap();
    assert_eq!(status.status, GitOperationStatus::Rejected);
    assert_public(&serde_json::to_vec(&status).unwrap());

    f.guard
        .set_secret_resolver(Arc::new(|_: &Namespace, _: &str| {
            Err(HubError::Git(format!(
                "resolver failed: {SECRET} {}",
                basic_token()
            )))
        }));
    assert_public(f.advertise().unwrap_err().to_string().as_bytes());

    // A missing Vault entry must never fall back to static credentials.
    // With no credential ID configured the legacy host secret still works.
    let config = GitRemoteConfig {
        canonical_repo: REPO.into(),
        bare_repo_path: PathBuf::new(),
        object_format: GitObjectFormat::Sha1,
        host_auth_secret: Some(SECRET.into()),
    };
    let mut remote = target(format!("{}/app.git", f.base), f.ca.clone(), true);
    f.guard
        .register_remote_with_target(config.clone(), remote.clone())
        .unwrap();
    f.guard
        .set_secret_resolver(Arc::new(|_: &Namespace, _: &str| Ok(None)));
    assert!(f.advertise().is_err());
    if let GitUpstreamTarget::RemoteHttps {
        vault_credential_id,
        ..
    } = &mut remote
    {
        *vault_credential_id = None;
    }
    f.guard.register_remote_with_target(config, remote).unwrap();
    assert_public(&f.advertise().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_errors_hide_credentials_and_leave_dispatched_refs_paused() {
    let error = Fixture::new("error").await;
    assert_public(error.advertise().unwrap_err().to_string().as_bytes());
    let post_error = Fixture::new("post-error").await;
    post_error
        .post("uncertain", &post_error.create(), 502)
        .await;
    let op = post_error
        .guard
        .get_operation(&namespace(), &OperationId::new("uncertain"))
        .unwrap()
        .unwrap();
    assert_eq!(op.status, GitOperationStatus::Unknown);
    assert_public(&serde_json::to_vec(&op).unwrap());
    assert_eq!(
        post_error
            .guard
            .reconcile_operation(&namespace(), &op.operation_id, now_ms())
            .unwrap()
            .status,
        GitOperationStatus::Unknown
    );
    post_error.post("blocked", &post_error.create(), 409).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_urls_private_ips_and_redirects_are_blocked() {
    let f = Fixture::new("redirect").await;
    for (url, private) in [
        ("http://127.0.0.1/app.git", true),
        ("https://bot:pass@127.0.0.1/app.git", true),
        ("https://169.254.169.254/latest", true),
        ("https://[::ffff:169.254.169.254]/repo", true),
        ("https://[fe80::1]/repo", true),
        ("https://0.0.0.0/repo", true),
        ("https://192.0.2.1/repo", true),
        ("https://127.0.0.1/repo", false),
        ("https://[::ffff:127.0.0.1]/repo", false),
        ("https://10.1.0.1/repo", false),
        ("https://100.64.0.1/repo", false),
        ("https://[fc00::1]/repo", false),
    ] {
        let result = f.guard.register_upstream(
            "bad".into(),
            GitObjectFormat::Sha1,
            target(url.to_owned(), f.ca.clone(), private),
        );
        assert!(result.is_err(), "accepted {url}");
    }
    assert!(f.advertise().is_err());
    assert_eq!(f.upstream.requests.load(SeqCst), 1, "followed redirect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_acknowledgements_pause_retries_until_remote_confirmation() {
    let f = Fixture::new("bearer").await;
    let push = f.create();
    f.guard.set_next_fault(GitRemoteFault::DropReplyAfterApply);
    f.post("lost", &push, 502).await;
    assert_eq!(f.refs()[FIX], f.head());
    // Restart both the guard and the UDS server against the same journal.
    f.hub.release_capsule_hub(&capsule()).await;
    drop((f.guard, f.hub));
    let f = Fixture::attach(f.tmp, f.upstream, f.base, "bearer").await;
    let id = OperationId::new("lost");
    assert_eq!(
        f.guard
            .get_operation(&namespace(), &id)
            .unwrap()
            .unwrap()
            .status,
        GitOperationStatus::Unknown
    );
    let before = f.upstream.requests.load(SeqCst);
    f.post("lost", &push, 409).await;
    f.post("retry", &push, 409).await;
    assert_eq!(f.upstream.requests.load(SeqCst), before);
    let op = f
        .guard
        .reconcile_operation(&namespace(), &id, now_ms())
        .unwrap();
    assert_eq!(op.status, GitOperationStatus::ReconciledConfirmed);
    assert_eq!(op.refs[0].observed_oid, Some(f.head()));
    assert_eq!(f.upstream.requests.load(SeqCst), before + 1);
    assert!(!f.guard.is_retry_paused_for_ref(REPO, FIX).unwrap());

    f.guard.set_next_fault(GitRemoteFault::DropReplyBeforeApply);
    let other = "refs/heads/karyon-fix/cve-2";
    let push = encode_receive_pack_request(&[(ZERO, &f.head(), other)], &f.pack());
    f.post("before", &push, 502).await;
    assert_eq!(f.upstream.pushes.load(SeqCst), 1);
    let op = f
        .guard
        .reconcile_operation(&namespace(), &OperationId::new("before"), now_ms())
        .unwrap();
    assert_eq!(op.status, GitOperationStatus::Unknown);
    assert!(f.guard.is_retry_paused_for_ref(REPO, other).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "loopback performance probe; run with --ignored --nocapture on an idle host"]
async fn median_overhead_for_twenty_100_kib_pushes() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new("app.git").await;
    git(
        f.upstream.bare.parent().unwrap(),
        &["init", "--bare", "--object-format=sha1", "direct.git"],
        &[],
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(&f.ca).unwrap()).unwrap(),
        )
        .build()
        .unwrap();
    let mut direct = Vec::new();
    let mut proxied = Vec::new();
    for i in 0..20 {
        // Independent roots and incompressible blobs keep the pack size
        // constant. Both bare repos receive exactly the same new objects.
        let data: Vec<_> = (0_u32..3200)
            .flat_map(|n| Sha256::digest((3200 * i + n).to_le_bytes()))
            .collect();
        std::fs::write(f.client.join("payload.bin"), data).unwrap();
        git(&f.client, &["add", "payload.bin"], &[]);
        git(&f.client, &["commit", "--amend", "-m", "probe"], &[]);
        let pack = f.pack();
        assert!((100_000..105_000).contains(&pack.len()));
        let name = format!("refs/heads/karyon-fix/bench-{i}");
        let body = encode_receive_pack_request(&[(ZERO, &f.head(), &name)], &pack);
        let start = Instant::now();
        let result = client
            .post(format!("{}/direct.git/{RECEIVE}", f.base))
            .basic_auth("x-access-token", Some(SECRET))
            .header(header::ACCEPT, "application/x-git-receive-pack-result")
            .header(
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-request",
            )
            .body(body.clone())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        direct.push(start.elapsed().as_secs_f64() * 1000.0);
        assert!(String::from_utf8_lossy(&result).contains(&format!("ok {name}")));
        let start = Instant::now();
        let reply = f
            .guard
            .handle_receive_pack(
                &capsule(),
                &namespace(),
                Epoch(1),
                REPO,
                &OperationId::new(format!("bench-{i}")),
                &body,
                now_ms(),
            )
            .unwrap();
        proxied.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(reply.operation.status, GitOperationStatus::Succeeded);
    }
    let median = |mut samples: Vec<f64>| {
        samples.sort_by(f64::total_cmp);
        (samples[9] + samples[10]) / 2.0
    };
    let direct = median(direct);
    let proxied = median(proxied);
    let overhead = proxied - direct;
    println!(
        "median direct {direct:.2} ms, median proxied {proxied:.2} ms, proxy overhead {overhead:.2} ms"
    );
    assert!(overhead <= 15.0, "median overhead {overhead:.2} ms");
}
