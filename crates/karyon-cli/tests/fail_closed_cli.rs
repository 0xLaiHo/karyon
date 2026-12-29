//! Verifies Fail-Closed CLI behavior for `karyon node` and `karyon up`:
//! running without root privileges and without `--dev-unisolated` MUST exit non-zero
//! immediately rather than silently falling back to `FakeMemorySubstrate`.

#[cfg(target_os = "linux")]
mod linux_cli_fail_closed {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    fn karyon_bin() -> &'static str {
        env!("CARGO_BIN_EXE_karyon")
    }

    fn spawn_as_nobody(args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(karyon_bin());
        cmd.args(args);
        // SAFETY: Only calls async-signal-safe `setgroups`, `setresgid`, `setresuid` in child.
        unsafe {
            cmd.pre_exec(|| {
                if libc::geteuid() == 0 {
                    let _ = libc::setgroups(0, std::ptr::null());
                    if libc::setresgid(65534, 65534, 65534) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setresuid(65534, 65534, 65534) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        cmd.output().expect("execute karyon binary as nobody")
    }

    #[test]
    fn karyon_node_fails_closed_when_non_root_without_dev_unisolated() {
        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
        let state_str = tmp.path().to_string_lossy().into_owned();
        let out = spawn_as_nobody(&[
            "node",
            "--state-dir",
            &state_str,
            "--server-addr",
            "127.0.0.1:19999",
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "karyon node without root or --dev-unisolated MUST fail closed, exited 0! stderr={stderr}"
        );
        assert!(
            stderr.contains("--dev-unisolated") || stderr.contains("Fail-Closed"),
            "expected Fail-Closed diagnostic mentioning --dev-unisolated, got: {stderr}"
        );
    }

    #[test]
    fn karyon_up_fails_closed_when_non_root_without_dev_unisolated() {
        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
        let state_str = tmp.path().to_string_lossy().into_owned();
        let out = spawn_as_nobody(&[
            "up",
            "--state-dir",
            &state_str,
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "karyon up without root or --dev-unisolated MUST fail closed, exited 0! stderr={stderr}"
        );
        assert!(
            stderr.contains("--dev-unisolated") || stderr.contains("Fail-Closed"),
            "expected Fail-Closed diagnostic mentioning --dev-unisolated, got: {stderr}"
        );
    }
}

#[test]
fn systemd_units_and_witness_script_exist_and_have_valid_contracts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for role in ["server", "node"] {
        let unit =
            std::fs::read_to_string(root.join(format!("deploy/systemd/karyon-{role}.service")))
                .expect("systemd unit");
        assert!(!unit.contains('\r'));
        for setting in [
            "KillSignal=SIGTERM",
            "KillMode=process",
            "Restart=on-failure",
        ] {
            assert!(
                unit.lines().any(|line| line == setting),
                "{role}: {setting}"
            );
        }
        if role == "node" {
            assert!(unit.lines().any(|line| line == "Delegate=yes"));
        }
    }
    let witness = std::fs::read_to_string(root.join("scripts/qualify/cluster_witness.sh"))
        .expect("cluster witness script");
    assert!(witness.starts_with("#!/usr/bin/env bash\n"));
    assert!(witness.lines().any(|line| line == "set -euo pipefail"));
    assert!(!witness.contains('\r'));
}

#[cfg(target_os = "linux")]
mod graceful_shutdown {
    use reqwest::{Client, StatusCode};
    use serde_json::Value;
    use std::fs;
    use std::net::{SocketAddr, TcpListener};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};
    use tokio::time::{sleep, timeout};

    const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
    const STOP_TIMEOUT: Duration = Duration::from_secs(5);

    fn karyon() -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_karyon"));
        cmd.env("TOKIO_WORKER_THREADS", "2");
        cmd
    }

    struct Process(Child);

    impl Process {
        fn spawn(cmd: &mut Command) -> Self {
            Self(cmd.spawn().expect("spawn karyon"))
        }

        async fn terminate(&mut self) {
            let start = Instant::now();
            // SAFETY: The guard owns this unreaped child, so its PID cannot be reused.
            assert_eq!(
                unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) },
                0
            );
            loop {
                let status = self.0.try_wait().expect("poll child");
                assert!(
                    start.elapsed() < STOP_TIMEOUT,
                    "SIGTERM exceeded five seconds"
                );
                if let Some(status) = status {
                    assert_eq!(status.code(), Some(0), "graceful exit: {status}");
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        }

        fn kill(&mut self) {
            self.0.kill().expect("kill Raft peer");
            self.0.wait().expect("reap Raft peer");
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Server {
        id: usize,
        state: PathBuf,
        tls: PathBuf,
        http: SocketAddr,
        tunnel: SocketAddr,
        raft: SocketAddr,
    }

    impl Server {
        fn start(&self, peers: Option<&str>, bootstrap: Option<bool>, https: bool) -> Process {
            let mut cmd = karyon();
            cmd.args(["server", "--api-key", "test-admin", "--raft-id"])
                .arg(self.id.to_string())
                .arg("--http-listen")
                .arg(self.http.to_string())
                .arg("--tunnel-listen")
                .arg(self.tunnel.to_string())
                .arg("--raft-listen")
                .arg(self.raft.to_string())
                .arg("--state-dir")
                .arg(&self.state)
                .arg("--tls-dir")
                .arg(&self.tls);
            if let Some(peers) = peers {
                cmd.args(["--peers", peers]);
            }
            if let Some(bootstrap) = bootstrap {
                cmd.arg(if bootstrap {
                    "--bootstrap"
                } else {
                    "--bootstrap=false"
                });
            }
            if https {
                cmd.arg("--http-tls");
            }
            Process::spawn(&mut cmd)
        }
    }

    fn cert(cmd: &mut Command) {
        let output = cmd.output().expect("execute cert command");
        assert!(
            output.status.success(),
            "cert command: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn provision(root: &Path, count: usize) -> Vec<Server> {
        let ca = root.join("ca");
        cert(karyon().args(["cert", "init-ca", "--out-dir"]).arg(&ca));
        // Hold all ephemeral port reservations until every peer has its addresses.
        let ports: Vec<_> = (0..3 * count)
            .map(|_| TcpListener::bind("127.0.0.1:0").expect("reserve port"))
            .collect();
        ports
            .chunks_exact(3)
            .enumerate()
            .map(|(i, ports)| {
                let id = i + 1;
                let tls = root.join(format!("tls-{id}"));
                for role in ["issue-server", "issue-raft-peer"] {
                    let mut cmd = karyon();
                    cmd.args(["cert", role, "--ca-dir"])
                        .arg(&ca)
                        .arg("--out-dir")
                        .arg(&tls)
                        .args(["--ip", "127.0.0.1"]);
                    if role == "issue-raft-peer" {
                        cmd.arg("--raft-id").arg(id.to_string());
                    }
                    cert(&mut cmd);
                }
                assert!(
                    !tls.join("ca.key.der")
                        .try_exists()
                        .expect("check server TLS directory")
                );
                Server {
                    id,
                    state: root.join(format!("state-{id}")),
                    tls,
                    http: ports[0].local_addr().unwrap(),
                    tunnel: ports[1].local_addr().unwrap(),
                    raft: ports[2].local_addr().unwrap(),
                }
            })
            .collect()
    }

    fn client(root: &Path) -> Client {
        let der = fs::read(root.join("ca/ca.cert.der")).expect("read cluster CA");
        Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(&der).expect("DER CA"))
            .timeout(Duration::from_secs(2))
            .build()
            .expect("probe client")
    }

    async fn probe(client: &Client, url: &str, expected: StatusCode, limit: Duration) -> Value {
        timeout(limit, async {
            loop {
                if let Ok(response) = client.get(url).send().await
                    && response.status() == expected
                {
                    return response.json().await.expect("probe JSON");
                }
                sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{url} did not return {expected} within {limit:?}"))
    }

    async fn healthy(client: &Client, base: &str, role: &str) -> Value {
        let live = probe(
            client,
            &format!("{base}/livez"),
            StatusCode::OK,
            BOOT_TIMEOUT,
        )
        .await;
        assert_eq!(live["status"], "alive");
        assert_eq!(live["role"], role);
        let ready = probe(
            client,
            &format!("{base}/readyz"),
            StatusCode::OK,
            BOOT_TIMEOUT,
        )
        .await;
        assert_eq!(ready["role"], role);
        assert_eq!(ready["ready"], true);
        ready
    }

    #[tokio::test]
    async fn server_livez_readyz_quorum_loss_and_sigterm_exit_zero() {
        let single = tempfile::tempdir().unwrap();
        let server = provision(single.path(), 1).pop().unwrap();
        let https_client = client(single.path());
        let url = format!("https://{}", server.http);
        let mut process = server.start(None, Some(true), true);
        let before = healthy(&https_client, &url, "server").await;
        assert_eq!(before["raftId"], 1);
        assert_eq!(before["leaderId"], 1);
        assert!(before["clusterId"].is_string());
        process.terminate().await;
        let mut restarted = server.start(None, None, true);
        let after = healthy(&https_client, &url, "server").await;
        assert_eq!(before["clusterId"], after["clusterId"]);
        restarted.terminate().await;

        let cluster = tempfile::tempdir().unwrap();
        let servers = provision(cluster.path(), 3);
        let peers = servers
            .iter()
            .map(|s| format!("{}={}", s.id, s.raft))
            .collect::<Vec<_>>()
            .join(",");
        let mut members: Vec<_> = servers
            .iter()
            .map(|s| s.start(Some(&peers), Some(s.id == 1), false))
            .collect();
        let client = client(cluster.path());
        for s in &servers {
            let body = healthy(&client, &format!("http://{}", s.http), "server").await;
            assert_eq!(body["raftId"], s.id);
        }
        members[1].kill();
        members[2].kill();
        sleep(Duration::from_millis(175)).await;
        let base = format!("http://{}", servers[0].http);
        let ready_url = format!("{base}/readyz");
        let live_url = format!("{base}/livez");
        let (ready, live) = tokio::join!(
            probe(
                &client,
                &ready_url,
                StatusCode::SERVICE_UNAVAILABLE,
                STOP_TIMEOUT
            ),
            probe(&client, &live_url, StatusCode::OK, STOP_TIMEOUT),
        );
        assert_eq!(ready["ready"], false);
        assert_eq!(live["status"], "alive");
        members[0].terminate().await;
    }

    #[tokio::test]
    async fn node_livez_readyz_and_sigterm_graceful_exit_and_wal_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let server = provision(root, 1).pop().unwrap();
        let mut controller = server.start(None, None, false);
        let client = client(root);
        healthy(&client, &format!("http://{}", server.http), "server").await;
        let node_id = "probe-node-1";
        let tls = root.join("node-tls");
        cert(
            karyon()
                .args(["cert", "issue-node", "--ca-dir"])
                .arg(root.join("ca"))
                .arg("--out-dir")
                .arg(&tls)
                .args(["--node-id", node_id]),
        );
        let public_key = "capsule-token.ed25519.pub";
        fs::copy(server.tls.join(public_key), tls.join(public_key)).expect("copy public verifier");
        let metrics = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let state = root.join("node-state");
        let mut node = Process::spawn(
            karyon()
                .args(["node", "--dev-unisolated", "--node-id", node_id])
                .arg("--metrics-listen")
                .arg(metrics.to_string())
                .arg("--server-addr")
                .arg(server.tunnel.to_string())
                .arg("--state-dir")
                .arg(&state)
                .arg("--tls-dir")
                .arg(&tls),
        );
        let body = healthy(&client, &format!("http://{metrics}"), "node").await;
        assert_eq!(body["nodeId"], node_id);
        assert_eq!(body["connected"], true);
        assert_eq!(body["leaseValid"], true);
        node.terminate().await;
        let db = state.join("node-journal.sqlite");
        assert!(db.is_file(), "node journal must exist before opening");
        match fs::metadata(state.join("node-journal.sqlite-wal")) {
            Ok(meta) => assert_eq!(meta.len(), 0, "uncheckpointed node journal WAL"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
        }
        let conn = rusqlite::Connection::open(db).expect("open node journal");
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        controller.terminate().await;
    }
}
