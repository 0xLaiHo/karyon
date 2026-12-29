#[path = "support/karyon_binary.rs"]
pub mod fixture;

use std::path::{Path, PathBuf};

#[test]
fn resolves_same_profile_in_both_cargo_layouts() {
    let profile = Path::new("custom-target/x86_64-unknown-linux-gnu/release");
    let expected = profile.join(format!("karyon{}", std::env::consts::EXE_SUFFIX));
    for layout in ["deps/fork_test", "build/karyon-node/83cf/out/fork_test"] {
        assert_eq!(fixture::binary_path(None, &profile.join(layout)), expected);
    }
}

#[test]
fn explicit_binary_takes_precedence_over_layout() {
    let binary = PathBuf::from("qualified-build/karyon");
    assert_eq!(
        fixture::binary_path(Some(binary.clone()), Path::new("test")),
        binary
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_binaries_dual_plane_mtls_and_any_server_matrix() {
    production::exercise_matrix().await;
}

#[cfg(target_os = "linux")]
mod production {
    use super::fixture;
    use futures::{SinkExt, StreamExt};
    use karyon_broker::CapsuleTokenSigner;
    use karyon_control::mtls;
    use karyon_schema::{CapsuleSpec, NodeId};
    use reqwest::{Client, RequestBuilder, Response};
    use serde_json::{Value, json};
    use std::{
        collections::BTreeSet,
        fs,
        net::{Ipv4Addr, SocketAddr, TcpListener},
        path::{Path, PathBuf},
        process::{Child, Command},
        sync::Arc,
        time::Duration,
    };
    use tokio::time::{sleep, timeout};
    use tokio_tungstenite::{
        Connector, connect_async_tls_with_config,
        tungstenite::{Message, client::IntoClientRequest},
    };

    const ADMIN: &str = "pr4b-test-admin";
    const NODE: &str = "pr4b-node";
    const IMAGE: &str = "local/wave4:1";

    fn append(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8], mode: u32) {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_cksum();
        builder.append_data(&mut h, name, data).expect("tar entry");
    }

    fn write_image(path: &Path, binaries: &[&str]) {
        let mut layer = tar::Builder::new(Vec::new());
        append(&mut layer, "workspace/baseline", b"initial\n", 0o644);
        // A runnable shell with its Linux dynamic loader and libraries; no registry or internet dependency.
        let mut files: BTreeSet<String> = BTreeSet::new();
        for binary in binaries {
            files.insert((*binary).into());
            let ldd = Command::new("ldd").arg(binary).output().expect("ldd");
            assert!(ldd.status.success());
            files.extend(
                String::from_utf8(ldd.stdout)
                    .expect("ldd output")
                    .split_whitespace()
                    .filter(|s| s.starts_with('/'))
                    .map(str::to_owned),
            );
        }
        for lib in files {
            append(
                &mut layer,
                lib.trim_start_matches('/'),
                &fs::read(&lib).expect("read guest executable or library"),
                0o755,
            );
        }
        let mut image = tar::Builder::new(Vec::new());
        append(
            &mut image,
            "manifest.json",
            &serde_json::to_vec(
                &json!([{"Config":"config.json","RepoTags":[IMAGE],"Layers":["layer.tar"]}]),
            )
            .expect("manifest"),
            0o644,
        );
        append(
            &mut image,
            "config.json",
            br#"{"config":{"Env":["PATH=/bin:/usr/bin"],"WorkingDir":"/workspace"}}"#,
            0o644,
        );
        append(
            &mut image,
            "layer.tar",
            &layer.into_inner().expect("layer"),
            0o644,
        );
        fs::write(path, image.into_inner().expect("image")).expect("write image");
    }

    #[derive(Default)]
    struct Daemons(Vec<Child>);

    impl Daemons {
        fn spawn(&mut self, command: &mut Command) {
            self.0.push(
                command
                    .env("TOKIO_WORKER_THREADS", "2")
                    .spawn()
                    .expect("start karyon"),
            );
        }
    }

    impl Drop for Daemons {
        fn drop(&mut self) {
            for child in self.0.iter_mut().rev() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct Server {
        id: u64,
        http: SocketAddr,
        tunnel: SocketAddr,
        raft: SocketAddr,
        tls: PathBuf,
    }

    fn provision_servers(root: &Path, signer: &CapsuleTokenSigner) -> Vec<Server> {
        let ca = root.join("ca");
        mtls::init_ca_in_dir(&ca, None, 7, false).expect("create test CA");
        let ports: Vec<_> = (0..9)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve port"))
            .collect();
        let sans = [Ipv4Addr::LOCALHOST.into()];
        ports
            .chunks_exact(3)
            .enumerate()
            .map(|(index, ports)| {
                let id = index as u64 + 1;
                let tls = root.join(format!("tls-{id}"));
                mtls::issue_server_cert_in_dir(&ca, &tls, &[], &sans, 7).expect("server cert");
                mtls::issue_raft_peer_cert_in_dir(&ca, &tls, id, &[], &sans, 7).expect("raft cert");
                mtls::write_secret_file_0600(
                    &tls.join("capsule-token.ed25519.key"),
                    &signer.secret_bytes(),
                )
                .expect("shared cluster token signer");
                Server {
                    id,
                    http: ports[0].local_addr().unwrap(),
                    tunnel: ports[1].local_addr().unwrap(),
                    raft: ports[2].local_addr().unwrap(),
                    tls,
                }
            })
            .collect()
    }

    async fn ready_json(client: &Client, url: &str, accepts: impl Fn(&Value) -> bool) -> Value {
        timeout(Duration::from_secs(35), async {
            loop {
                if let Ok(response) = client.get(url).send().await
                    && response.status().is_success()
                    && let Ok(body) = response.json::<Value>().await
                    && accepts(&body)
                {
                    return body;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {url}"))
    }

    async fn success(request: RequestBuilder) -> Response {
        let response = request.send().await.expect("daemon request");
        let status = response.status();
        if !status.is_success() {
            let url = response.url().clone();
            panic!(
                "{url}: {status}: {}",
                response.text().await.expect("error body")
            );
        }
        response
    }

    async fn check_pty(server: SocketAddr, capsule: &str, ca: Vec<u8>) {
        let mut req = format!("wss://{server}/v1/capsules/{capsule}/pty?cols=80&rows=24")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("Authorization", format!("Bearer {ADMIN}").parse().unwrap());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.into()).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        timeout(Duration::from_secs(15), async {
            let (mut ws, _) = connect_async_tls_with_config(
                req,
                None,
                true,
                Some(Connector::Rustls(Arc::new(tls))),
            )
            .await
            .expect("open relayed PTY");
            ws.send(Message::Text(
                r#"{"type":"resize","cols":121,"rows":43}"#.into(),
            ))
            .await
            .unwrap();
            // Match a complete line that only the shell's stty command can produce.
            ws.send(Message::Binary(b"echo; stty size; exit\n".to_vec().into()))
                .await
                .unwrap();
            let mut output = Vec::new();
            while let Some(frame) = ws.next().await {
                match frame.expect("PTY frame") {
                    Message::Binary(bytes) => output.extend_from_slice(&bytes),
                    Message::Close(_) => break,
                    _ => continue,
                }
                if String::from_utf8_lossy(&output)
                    .lines()
                    .any(|line| line.trim() == "43 121")
                {
                    let _ = ws.close(None).await;
                    return;
                }
            }
            panic!(
                "PTY closed before reporting the requested size: {}",
                String::from_utf8_lossy(&output)
            );
        })
        .await
        .expect("relayed PTY resize deadline");
    }

    pub(super) async fn exercise_matrix() {
        let root = tempfile::tempdir_in("/var/tmp").expect("short Linux state path");
        let root_path = root.path();
        let bin = std::env::var_os("KARYON_RELEASE_BINARY")
            .map(PathBuf::from)
            .unwrap_or_else(|| fixture::binary_path(None, &std::env::current_exe().unwrap()));
        assert!(
            bin.is_file(),
            "build karyon-cli or set KARYON_RELEASE_BINARY (looked for {})",
            bin.display()
        );
        let signer = CapsuleTokenSigner::generate();
        let servers = provision_servers(root_path, &signer);
        let ca = root_path.join("ca");
        let node_tls = root_path.join("node-tls");
        mtls::issue_node_cert_in_dir(&ca, &node_tls, &NodeId::new(NODE), 7).expect("node cert");
        fs::write(
            node_tls.join("capsule-token.ed25519.pub"),
            signer.verifier().public_bytes(),
        )
        .unwrap();
        let ca_der = fs::read(ca.join("ca.cert.der")).unwrap();
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {ADMIN}").parse().unwrap());
        let client = Client::builder()
            .no_proxy()
            .default_headers(headers)
            .add_root_certificate(reqwest::Certificate::from_der(&ca_der).unwrap())
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();

        let image = root_path.join("image.tar");
        let state = root_path.join("n");
        write_image(&image, &["/bin/sh", "/usr/bin/stty"]);
        let import = Command::new(&bin)
            .args(["image", "load"])
            .arg(&image)
            .args(["--image-ref", IMAGE, "--state-dir"])
            .arg(&state)
            .env("TOKIO_WORKER_THREADS", "2")
            .output()
            .expect("import offline image");
        assert!(
            import.status.success(),
            "image import: {}",
            String::from_utf8_lossy(&import.stderr)
        );

        let peers = servers
            .iter()
            .map(|s| format!("{}={}", s.id, s.raft))
            .collect::<Vec<_>>()
            .join(",");
        let mut daemons = Daemons::default();
        for server in &servers {
            daemons.spawn(
                Command::new(&bin)
                    .args(["server", "--http-tls", "--api-key", ADMIN])
                    .arg("--raft-id")
                    .arg(server.id.to_string())
                    .arg("--raft-listen")
                    .arg(server.raft.to_string())
                    .arg("--http-listen")
                    .arg(server.http.to_string())
                    .arg("--tunnel-listen")
                    .arg(server.tunnel.to_string())
                    .arg("--peers")
                    .arg(&peers)
                    .arg("--tls-dir")
                    .arg(&server.tls)
                    .arg("--state-dir")
                    .arg(root_path.join(format!("s{}", server.id))),
            );
        }
        let mut followers = vec![];
        for server in &servers {
            let body = ready_json(&client, &format!("https://{}/readyz", server.http), |r| {
                r["ready"] == true
            })
            .await;
            assert_eq!(body["raftId"], server.id);
            if body["leaderId"] != server.id {
                followers.push(server);
            }
        }
        let [host, ingress] = followers.as_slice() else {
            panic!("expected two followers")
        };
        daemons.spawn(
            Command::new(&bin)
                .args(["node", "--dev-unisolated", "--node-id", NODE])
                .arg("--server-addr")
                .arg(host.tunnel.to_string())
                .arg("--tls-dir")
                .arg(node_tls)
                .arg("--state-dir")
                .arg(state),
        );
        let base = format!("https://{}", ingress.http);
        let nodes = ready_json(&client, &format!("{base}/v1/nodes"), |r| {
            r["capacities"].as_array().is_some_and(|caps| {
                caps.iter()
                    .any(|c| c["nodeId"] == NODE && c["online"] == true)
            })
        })
        .await;
        assert_eq!(
            nodes["connectedNodes"],
            json!([]),
            "ingress must use the peer tunnel"
        );
        let capsules = format!("{base}/v1/capsules");
        let spec = CapsuleSpec::minimal_for_test(IMAGE);
        let acquired: Value = success(client.post(&capsules).json(&spec))
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(acquired["record"]["nodeId"], NODE);
        let id = acquired["record"]["capsuleId"]
            .as_str()
            .expect("capsule id");
        let capsule = format!("{capsules}/{id}");
        let exec: Value = success(
            client
                .post(format!("{capsule}/exec"))
                .json(&json!({"command":["/bin/sh", "-c", "echo PR4B_BIN_EXEC_OK"]})),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(exec["exitCode"], 0);
        assert_eq!(exec["stdout"], "PR4B_BIN_EXEC_OK\n");

        let fork: Value = success(
            client
                .post(format!("{capsule}/fork"))
                .header("Idempotency-Key", "binary-fork")
                .json(&json!({"parentId": id, "timeoutMs": 10000})),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(fork["ready"], true);
        let many: Value = success(
            client
                .post(format!("{capsule}/fork-many"))
                .header("Idempotency-Key", "binary-many")
                .json(&json!({"parentId":id,"count":2,"timeoutMs":10000})),
        )
        .await
        .json()
        .await
        .unwrap();
        let children = many["children"].as_array().expect("batch children");
        assert_eq!(children.len(), 2);
        assert!(children.iter().all(|c| c["ready"] == true));

        let file = format!("{capsule}/files?path=hello.txt");
        success(client.put(&file).body("hello from ingress")).await;
        assert_eq!(
            success(client.get(file)).await.text().await.unwrap(),
            "hello from ingress"
        );
        let child = children[0]["childId"].as_str().unwrap();
        let events = success(client.get(format!("{capsules}/{child}/events"))).await;
        assert_eq!(events.headers()["content-type"], "text/event-stream");
        let replay = events.text().await.expect("complete SSE replay");
        assert!(
            replay.lines().any(|line| line == "event: forkReady") && replay.contains(child),
            "missing child's fork-ready event: {replay}"
        );
        check_pty(ingress.http, id, ca_der).await;
        for released_id in children
            .iter()
            .chain([&fork])
            .map(|c| c["childId"].as_str().unwrap())
            .chain([id])
        {
            let release: Value = success(client.post(format!("{capsules}/{released_id}/release")))
                .await
                .json()
                .await
                .unwrap();
            assert_eq!(release["capsuleId"], released_id);
        }
    }
}
