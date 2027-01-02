use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn karyon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_karyon")
}

struct ChildGuard {
    child: Child,
    #[cfg(unix)]
    shims_root: Option<std::path::PathBuf>,
}

impl ChildGuard {
    fn spawn(command: &mut Command, state: Option<&Path>) -> Self {
        #[cfg(not(unix))]
        let _ = state;
        Self {
            child: command.spawn().expect("spawn smoke test child"),
            #[cfg(unix)]
            shims_root: state.map(|p| p.join("node-runtime/shims")),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            #[cfg(unix)]
            if self.shims_root.is_some() {
                // Keep the child unreaped until signaling so its PID cannot be recycled.
                let _ = Command::new("kill")
                    .args(["-TERM", &self.child.id().to_string()])
                    .status();
                for _ in 0..50 {
                    if matches!(self.child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        #[cfg(unix)]
        if let Some(dir) = &self.shims_root {
            shutdown_detached_shims(dir);
        }
    }
}

#[cfg(unix)]
fn shutdown_detached_shims(dir: &Path) {
    use std::os::unix::net::UnixStream;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let sock = entry.path().join("shim.sock");
        // shim-config.json is written before spawning. A panic during startup
        // can leave a live child that has yet to bind its socket.
        for _ in 0..50 {
            if let Ok(mut stream) = UnixStream::connect(&sock) {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                // Length-prefixed MessagePack for ShimRpcRequest::Shutdown.
                let request = b"\x81\xa2op\xa8shutdown";
                if stream
                    .write_all(&(request.len() as u32).to_be_bytes())
                    .is_ok()
                    && stream.write_all(request).is_ok()
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        for _ in 0..50 {
            if !sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        #[cfg(target_os = "linux")]
        kill_remaining_shim(&sock);
    }
}

// Pin the process before checking its exact --sock path. This also covers
// shims caught between spawning and binding or unable to service the RPC.
#[cfg(target_os = "linux")]
fn kill_remaining_shim(sock: &Path) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        // SAFETY: pidfd_open takes a numeric PID and zero flags.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            continue;
        }
        // SAFETY: successful pidfd_open returns a new owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let argv: Vec<_> = cmdline.split(|b| *b == 0).collect();
        if argv.get(1).copied() == Some(b"internal-shim")
            && argv
                .windows(2)
                .any(|w| w == [b"--sock".as_slice(), sock.as_os_str().as_bytes()])
        {
            // SAFETY: the opened pidfd pins the verified process; no siginfo is supplied.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: the pidfd stays open while poll waits for the shim to exit.
            unsafe { libc::poll(&mut poll, 1, 1_000) };
        }
    }
}

#[test]
fn single_binary_supports_help_driver_worker_and_internal_shim() {
    // 1. CLI --help
    let help = Command::new(karyon_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("up"));
    assert!(stdout.contains("server"));
    assert!(stdout.contains("node"));
    assert!(stdout.contains("internal-shim"));

    // 2. Real resident driver worker subprocess: creates worker.lock, handles quiesce, removes lock, exits 0
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let mut worker = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args(["internal-driver-worker", "--home"])
            .arg(&home)
            .arg("--workspace")
            .arg(&ws)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
        None,
    );

    // Wait briefly for lock file to appear
    let lock_file = home.join(".karyon-state/worker.lock");
    for _ in 0..40 {
        if lock_file.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        lock_file.exists(),
        "resident driver worker must create worker.lock"
    );

    {
        let mut stdin = worker.child.stdin.take().unwrap();
        writeln!(stdin, "{{\"cmd\":\"quiesce\"}}").unwrap();
        stdin.flush().unwrap();
    }
    let mut reader = BufReader::new(worker.child.stdout.take().unwrap());
    let mut ack = String::new();
    reader.read_line(&mut ack).unwrap();
    assert!(ack.contains("\"quiesced\""), "unexpected worker ack: {ack}");
    let status = worker.child.wait().unwrap();
    assert!(status.success());
    assert!(
        !lock_file.exists(),
        "worker.lock must be cleaned up on clean exit"
    );

    // 3. Real detached `karyon internal-shim` UDS daemon on Unix
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let sock = tmp.path().join("shim.sock");
        let shim = ChildGuard::spawn(
            Command::new(karyon_bin())
                .args([
                    "internal-shim",
                    "--capsule",
                    "cap_smoke",
                    "--epoch",
                    "7",
                    "--sock",
                ])
                .arg(&sock),
            None,
        );
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(sock.exists(), "internal-shim must bind shim.sock");
        let stream = UnixStream::connect(&sock).unwrap();
        let mut s_reader = BufReader::new(stream);
        let mut line = String::new();
        s_reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"cap_smoke\""));
        assert!(line.contains("\"epoch\":7"));
        drop(shim);
    }
}

#[tokio::test]
async fn single_binary_karyon_up_serves_v1_health() {
    let tmp = tempfile::tempdir().unwrap();
    // Pick an ephemeral port
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let proc = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args([
                "up",
                "--listen",
                &addr.to_string(),
                "--state-dir",
                tmp.path().to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        Some(tmp.path()),
    );

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/health");
    let mut ok = false;
    for _ in 0..40 {
        if let Ok(resp) = client.get(&url).send().await
            && resp.status() == reqwest::StatusCode::OK
        {
            let txt = resp.text().await.unwrap();
            assert_eq!(txt, "ok");
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(proc);
    assert!(ok, "karyon up did not respond 200 ok on /v1/health");
}

#[tokio::test]
async fn separate_os_processes_karyon_server_and_node_connect_over_mtls_yamux() {
    let tmp = tempfile::tempdir().unwrap();
    let tls_dir = tmp.path().join("tls");
    let srv_dir = tmp.path().join("server");
    let node_dir = tmp.path().join("node");

    let p_http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = p_http.local_addr().unwrap();
    drop(p_http);
    let p_tun = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tun_addr = p_tun.local_addr().unwrap();
    drop(p_tun);

    let srv = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args([
                "server",
                "--http-listen",
                &http_addr.to_string(),
                "--tunnel-listen",
                &tun_addr.to_string(),
                "--state-dir",
                srv_dir.to_str().unwrap(),
                "--tls-dir",
                tls_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        None,
    );

    let client = reqwest::Client::new();
    let health_url = format!("http://{http_addr}/v1/health");
    let mut srv_up = false;
    for _ in 0..50 {
        if let Ok(resp) = client.get(&health_url).send().await
            && resp.status() == reqwest::StatusCode::OK
        {
            srv_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(srv_up, "karyon server did not start");

    let node = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args([
                "node",
                "--server-addr",
                &tun_addr.to_string(),
                "--state-dir",
                node_dir.to_str().unwrap(),
                "--node-id",
                "os-proc-node-1",
                "--tls-dir",
                tls_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        Some(&node_dir),
    );

    // Give node time to dial outbound mTLS + Yamux and register with Control SQLite WAL FULL
    let mut registered = false;
    let db_path = srv_dir.join("control.sqlite");
    for _ in 0..60 {
        if db_path.exists()
            && let Ok(conn) = rusqlite::Connection::open(&db_path)
            && let Ok(cnt) = conn.query_row::<i64, _, _>(
                "SELECT COUNT(*) FROM nodes WHERE node_id = 'os-proc-node-1'",
                [],
                |r| r.get(0),
            )
            && cnt == 1
        {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    drop(node);
    drop(srv);
    assert!(
        registered,
        "separate OS karyon node process failed to register over mTLS/Yamux"
    );
}

#[tokio::test]
async fn separate_os_process_karyon_node_auto_reconnects_after_server_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let tls_dir = tmp.path().join("tls");
    let srv_dir = tmp.path().join("server");
    let node_dir = tmp.path().join("node");

    let p_http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = p_http.local_addr().unwrap();
    drop(p_http);
    let p_tun = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tun_addr = p_tun.local_addr().unwrap();
    drop(p_tun);

    let spawn_srv = || {
        ChildGuard::spawn(
            Command::new(karyon_bin())
                .args([
                    "server",
                    "--http-listen",
                    &http_addr.to_string(),
                    "--tunnel-listen",
                    &tun_addr.to_string(),
                    "--state-dir",
                    srv_dir.to_str().unwrap(),
                    "--tls-dir",
                    tls_dir.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
            None,
        )
    };

    let srv1 = spawn_srv();
    let client = reqwest::Client::new();
    let health_url = format!("http://{http_addr}/v1/health");
    let mut srv_up = false;
    for _ in 0..50 {
        if let Ok(resp) = client.get(&health_url).send().await
            && resp.status() == reqwest::StatusCode::OK
        {
            srv_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(srv_up, "first karyon server did not start");

    let mut node = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args([
                "node",
                "--server-addr",
                &tun_addr.to_string(),
                "--state-dir",
                node_dir.to_str().unwrap(),
                "--node-id",
                "reconnect-node-1",
                "--tls-dir",
                tls_dir.to_str().unwrap(),
                "--reconnect-backoff-ms",
                "50",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        Some(&node_dir),
    );

    let db_path = srv_dir.join("control.sqlite");
    let wait_epoch = |min_epoch: i64| {
        let db = db_path.clone();
        async move {
            for _ in 0..80 {
                if db.exists()
                    && let Ok(conn) = rusqlite::Connection::open(&db)
                    && let Ok(ep) = conn.query_row::<i64, _, _>(
                        "SELECT epoch FROM nodes WHERE node_id = 'reconnect-node-1'",
                        [],
                        |r| r.get(0),
                    )
                    && ep >= min_epoch
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            false
        }
    };

    assert!(wait_epoch(1).await, "node failed initial registration");

    // Kill first server -> node process stays alive and retries -> start second server on same port!
    drop(srv1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        node.child.try_wait().unwrap().is_none(),
        "karyon node must stay alive and keep retrying when server disconnects!"
    );

    let srv2 = spawn_srv();
    let reconnected = wait_epoch(2).await;

    drop(node);
    drop(srv2);

    assert!(
        reconnected,
        "karyon node failed to automatically reconnect and advance epoch >= 2 after server restart"
    );
}

#[tokio::test]
async fn single_binary_cli_supports_driver_token_auth_plugin_and_top_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    // 1. `karyon driver list` shows all embedded builtins
    let drv_list = Command::new(karyon_bin())
        .args(["driver", "list", "--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(drv_list.status.success());
    let drivers: Vec<serde_json::Value> = serde_json::from_slice(&drv_list.stdout).unwrap();
    for builtin in [
        "claude-code",
        "codex",
        "opencode",
        "pi",
        "exec",
        "acp-jsonl",
    ] {
        assert!(
            drivers.iter().any(|driver| driver["name"] == builtin),
            "missing builtin {builtin}"
        );
    }

    // 2. `karyon driver install --from-file`
    let fake_bin = tmp.path().join("fake-claude");
    std::fs::write(&fake_bin, b"#!/bin/sh\necho ok\n").unwrap();
    let drv_inst = Command::new(karyon_bin())
        .args(["driver", "install", "claude-code", "--from-file"])
        .arg(&fake_bin)
        .arg("--state-dir")
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(
        drv_inst.status.success(),
        "driver install failed: {}",
        String::from_utf8_lossy(&drv_inst.stderr)
    );
    assert!(String::from_utf8_lossy(&drv_inst.stdout).contains("sha256"));

    // 3. `karyon token create --namespace team-cli`
    let tok = Command::new(karyon_bin())
        .args(["token", "create", "--namespace", "team-cli", "--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(tok.status.success());
    let tok_json: serde_json::Value = serde_json::from_slice(&tok.stdout).unwrap();
    let raw_token = tok_json["token"].as_str().unwrap().to_owned();
    assert!(raw_token.starts_with("kry_api_"));

    // 4. `karyon auth add` encrypts into host Vault and prints fp-<8hex> fingerprint only
    let auth_add = Command::new(karyon_bin())
        .args([
            "auth",
            "add",
            "anthropic-main",
            "--provider",
            "anthropic",
            "--secret",
            "sk-ant-cli-smoke-secret",
            "--namespace",
            "team-cli",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(auth_add.status.success());
    let auth_out = String::from_utf8_lossy(&auth_add.stdout);
    assert!(auth_out.contains("fp-"));
    assert!(!auth_out.contains("sk-ant-cli-smoke-secret"));

    // 5. `karyon plugin push` packages directory into sha256-addressed tar.gz
    let plug_src = tmp.path().join("plug-src");
    std::fs::create_dir_all(&plug_src).unwrap();
    std::fs::write(plug_src.join("tool.txt"), "hello-plugin").unwrap();
    let plug = Command::new(karyon_bin())
        .args(["plugin", "push", "demo-cap"])
        .arg(&plug_src)
        .arg("--state-dir")
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(plug.status.success());
    assert!(String::from_utf8_lossy(&plug.stdout).contains("demo-cap"));

    // 6. Start `karyon up` using that state_dir (so created durable token authenticates it!) and run `karyon top --once`
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let up = ChildGuard::spawn(
        Command::new(karyon_bin())
            .args(["up", "--listen", &addr.to_string(), "--state-dir"])
            .arg(&state_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        Some(&state_dir),
    );

    let client = reqwest::Client::new();
    let health_url = format!("http://{addr}/v1/health");
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(r) = client.get(&health_url).send().await
            && r.status() == reqwest::StatusCode::OK
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "karyon up did not start");

    let top = Command::new(karyon_bin())
        .args([
            "top",
            "--once",
            "--api-url",
            &format!("http://{addr}"),
            "--api-key",
            &raw_token,
            "--namespace",
            "team-cli",
        ])
        .output()
        .unwrap();

    drop(up);
    assert!(
        top.status.success(),
        "karyon top --once failed: {}",
        String::from_utf8_lossy(&top.stderr)
    );
    let top_out = String::from_utf8_lossy(&top.stdout);
    assert!(top_out.contains("KARYON TOP"));
    assert!(top_out.contains("Connected Nodes: 1"));
}
