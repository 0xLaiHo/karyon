use super::{
    AuditCmd, BudgetCmd, CertCmd, CertRole, CertRotation, CertSans, ClusterApiArgs, ClusterMemberCmd,
};
use karyon_broker::Vault;
use karyon_control::audit::{
    AuditChainCheckpoint, GENESIS_AUDIT_HASH, verify_audit_chain_from_checkpoint,
};
use karyon_control::mtls::{
    CertIssueReport, extract_dns_and_ip_sans_from_cert_der, init_ca_in_dir, issue_node_cert_in_dir,
    issue_raft_peer_cert_in_dir, issue_server_cert_in_dir, rotate_ca_in_dir,
};
use karyon_control::raft::{ClusterMemberRole, ClusterMembersStatus};
use karyon_control::{ApiKeyAuth, StateEngine};
use karyon_drivers::DriverManager;
use karyon_oci::{CasImageStore, HttpRegistryFetcher, ImageStore};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, CapsuleSpec, GovernanceAuditEvent, Namespace, NodeId, PricingCatalog,
    SystemClock,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) fn cmd_cert(action: CertCmd) -> Result<(), Box<dyn std::error::Error>> {
    let report = match action {
        CertCmd::InitCa {
            out_dir,
            common_name,
            valid_days,
            force,
        } => init_ca_in_dir(&out_dir, common_name.as_deref(), valid_days, force)?,
        CertCmd::IssueServer { issue, sans } => issue_server_cert_in_dir(
            &issue.ca_dir,
            &issue.out_dir,
            &sans.dns,
            &sans.ip,
            issue.valid_days,
        )?,
        CertCmd::IssueRaftPeer {
            issue,
            raft_id,
            sans,
        } => issue_raft_peer_cert_in_dir(
            &issue.ca_dir,
            &issue.out_dir,
            raft_id,
            &sans.dns,
            &sans.ip,
            issue.valid_days,
        )?,
        CertCmd::IssueNode { issue, node_id } => issue_node_cert_in_dir(
            &issue.ca_dir,
            &issue.out_dir,
            &NodeId::new(node_id),
            issue.valid_days,
        )?,
        CertCmd::Rotate(rotation) => cmd_cert_rotate(rotation)?,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn cmd_cert_rotate(args: CertRotation) -> Result<CertIssueReport, Box<dyn std::error::Error>> {
    if args.finalize_ca && !matches!(args.role, CertRole::Ca) {
        return Err("--finalize-ca requires --role ca".into());
    }
    let days = args.valid_days.unwrap_or(365);
    let report = match args.role {
        CertRole::Ca => rotate_ca_in_dir(
            &args.ca_dir,
            Some(&args.out_dir),
            args.common_name.as_deref(),
            args.valid_days.unwrap_or(3650),
            args.finalize_ca,
        )?,
        CertRole::Node => {
            let id = args.node_id.ok_or("--role node requires --node-id")?;
            issue_node_cert_in_dir(&args.ca_dir, &args.out_dir, &NodeId::new(id), days)?
        }
        CertRole::Server => {
            let sans = rotation_sans(args.sans, &args.out_dir.join("server.cert.der"))?;
            issue_server_cert_in_dir(&args.ca_dir, &args.out_dir, &sans.dns, &sans.ip, days)?
        }
        CertRole::RaftPeer => {
            let id = args.raft_id.ok_or("--role raft-peer requires --raft-id")?;
            let path = args.out_dir.join(format!("raft-peer-{id}.cert.der"));
            let sans = rotation_sans(args.sans, &path)?;
            issue_raft_peer_cert_in_dir(&args.ca_dir, &args.out_dir, id, &sans.dns, &sans.ip, days)?
        }
    };
    Ok(report)
}

fn rotation_sans(sans: CertSans, cert: &Path) -> Result<CertSans, Box<dyn std::error::Error>> {
    if !sans.dns.is_empty() || !sans.ip.is_empty() {
        return Ok(sans);
    }
    let der = std::fs::read(cert)
        .map_err(|e| format!("cannot read existing SANs from {}: {e}", cert.display()))?;
    let (dns, ip) = extract_dns_and_ip_sans_from_cert_der(&der);
    Ok(CertSans { dns, ip })
}

pub fn load_or_create_vault_key(state_dir: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    std::fs::create_dir_all(state_dir)?;
    let key_path = state_dir.join("vault.master.key");
    if !key_path.exists() {
        use std::io::Write;
        let staging = state_dir.join(format!(".vault-key-{}", hex::encode(&Vault::generate_master_key()[..16])));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&staging)?;
        let result = (|| -> std::io::Result<()> {
            file.write_all(&Vault::generate_master_key())?;
            file.sync_all()?;
            match std::fs::hard_link(&staging, &key_path) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                res => res,
            }
        })();
        drop(file);
        std::fs::remove_file(staging)?;
        result?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::read(key_path)?.try_into().map_err(|_| "invalid Vault master key length".into())
}

pub(super) async fn cmd_node_maintenance(action: &str, args: super::NodeMaintenance) -> Result<(), Box<dyn std::error::Error>> {
    let mut url = reqwest::Url::parse(&args.server)?;
    url.path_segments_mut().map_err(|_| "invalid Control URL")?.pop_if_empty()
        .extend(["v1","nodes",&args.node_id,action]);
    url.query_pairs_mut().append_pair("graceTimeout", &args.grace_timeout.to_string());
    let mut request = reqwest::Client::new().post(url);
    if let Some(token) = args.api_key { request = request.bearer_auth(token); }
    let response = request.send().await?;
    if !response.status().is_success() {
        return Err(format!("Node {action} failed ({}): {}",response.status(), response.text().await?).into());
    }
    Ok(())
}

pub async fn cmd_image_load(
    state_dir: &Path,
    archive_path: &Path,
    image_ref: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = CasImageStore::new(
        state_dir.join("oci-cas"),
        4 * 1024 * 1024 * 1024,
        vec![],
        Arc::new(HttpRegistryFetcher::new()?),
    )?;
    let prepared = store.import_docker_archive(archive_path).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "image": image_ref,
            "manifestDigest": prepared.manifest_digest,
            "layers": prepared.layer_digests.len(),
        }))?
    );
    Ok(())
}

pub fn cmd_driver_install(
    state_dir: &Path,
    name: &str,
    from_file: &Path,
    sha256: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mgr = DriverManager::new(
        state_dir.join("drivers/bin"),
        Some(state_dir.join("drivers/manifests")),
    )?;
    let installed = mgr.install_driver(name, from_file, sha256)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "driver": installed.name,
            "binaryPath": installed.binary_path,
            "sha256": installed.sha256,
            "sizeBytes": installed.size_bytes,
        }))?
    );
    Ok(())
}

pub fn cmd_driver_register(
    state_dir: &Path,
    manifest_file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(manifest_file)?;
    let mut mgr = DriverManager::new(
        state_dir.join("drivers/bin"),
        Some(state_dir.join("drivers/manifests")),
    )?;
    let parsed = mgr.register_manifest_toml(&raw)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "registered": parsed.name,
            "binary": parsed.binary,
            "supportsSessionFork": parsed.supports_session_fork,
        }))?
    );
    Ok(())
}

pub fn cmd_driver_list(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mgr = DriverManager::new(
        state_dir.join("drivers/bin"),
        Some(state_dir.join("drivers/manifests")),
    )?;
    let list: Vec<serde_json::Value> = mgr
        .list_drivers()
        .into_iter()
        .map(|m| {
            serde_json::json!({
                "name": m.name,
                "binary": mgr.resolved_binary_for(m),
                "version": m.driver_version,
                "supportsSessionFork": m.supports_session_fork,
                "sessionless": m.sessionless,
            })
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&list)?);
    Ok(())
}

pub fn cmd_token_create(
    state_dir: &Path,
    namespace: &str,
    label: &str,
    is_admin: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let _state_lock = karyon_control::raft::lock_state_dir(state_dir)?;
    let engine = Arc::new(StateEngine::open(
        &state_dir.join("control.sqlite"),
        Arc::new(SystemClock),
    )?);
    let auth = ApiKeyAuth::new(engine);
    let (token, record) = auth.create_key(Namespace::new(namespace), label, is_admin, None)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "token": token,
            "record": record,
        }))?
    );
    Ok(())
}

pub fn cmd_auth_add(
    state_dir: &Path,
    namespace: &str,
    credential_id: &str,
    provider: &str,
    secret: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = load_or_create_vault_key(state_dir)?;
    let vault = Vault::open(&state_dir.join("vault.sqlite"), key)?;
    let meta = vault.put_secret(
        &Namespace::new(namespace),
        credential_id,
        provider,
        secret,
        None,
        None,
    )?;
    println!("{}", serde_json::to_string_pretty(&meta)?);
    Ok(())
}

pub fn cmd_auth_import(
    state_dir: &Path,
    namespace: &str,
    json_file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(json_file)?;
    let items: Vec<serde_json::Value> = serde_json::from_str(&raw)?;
    let key = load_or_create_vault_key(state_dir)?;
    let vault = Vault::open(&state_dir.join("vault.sqlite"), key)?;
    let mut imported = Vec::new();
    for item in items {
        let cred_id = item["credentialId"]
            .as_str()
            .ok_or("missing credentialId in import item")?;
        let provider = item["provider"].as_str().unwrap_or("generic");
        let secret = item["secret"].as_str().ok_or("missing secret in import item")?;
        let refresh = item["refreshToken"].as_str();
        let meta = vault.put_secret(
            &Namespace::new(namespace),
            cred_id,
            provider,
            secret,
            refresh,
            item["expiresAtMs"].as_i64(),
        )?;
        imported.push(meta);
    }
    println!("{}", serde_json::to_string_pretty(&imported)?);
    Ok(())
}

pub fn cmd_plugin_push(
    state_dir: &Path,
    name: &str,
    source_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if !source_dir.is_dir() {
        return Err(format!("plugin source dir '{}' not found", source_dir.display()).into());
    }
    let plugins_dir = state_dir.join("plugins");
    std::fs::create_dir_all(&plugins_dir)?;
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(enc);
    tar.append_dir_all(".", source_dir)?;
    let bytes = tar.into_inner()?.finish()?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let out_path: PathBuf = plugins_dir.join(format!("{name}-{}.tar.gz", &sha256[..12]));
    std::fs::write(&out_path, &bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "plugin": name,
            "artifactPath": out_path,
            "sha256": sha256,
            "bytes": bytes.len(),
        }))?
    );
    Ok(())
}

pub async fn cmd_apply(
    api_url: &str,
    api_key: Option<&str>,
    file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(file)?;
    let spec: CapsuleSpec = serde_json::from_str(&raw)?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    let mut req = client
        .post(format!("{}/v1/capsules", api_url.trim_end_matches('/')))
        .header("X-Karyon-Namespace", &spec.namespace.0)
        .json(&spec);
    if let Some(k) = api_key {
        req = req.bearer_auth(k);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(format!("apply failed ({status}): {body}").into());
    }
    println!("{body}");
    Ok(())
}

pub async fn cmd_exec(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    capsule_id: &str,
    stdin: bool,
    tty: bool,
    command: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    if stdin || tty {
        return cmd_exec_interactive(api_url, api_key, namespace, capsule_id, tty, command).await;
    }
    let client = reqwest::Client::builder().no_proxy().build()?;
    let mut req = client
        .post(format!(
            "{}/v1/capsules/{capsule_id}/exec",
            api_url.trim_end_matches('/')
        ))
        .header("X-Karyon-Namespace", namespace)
        .json(&serde_json::json!({ "command": command }));
    if let Some(k) = api_key {
        req = req.bearer_auth(k);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let val: serde_json::Value = resp.json().await?;
    if !status.is_success() {
        return Err(format!("exec failed ({status}): {val}").into());
    }
    if let Some(out) = val["stdout"].as_str() {
        print!("{out}");
    }
    if let Some(err) = val["stderr"].as_str() {
        eprint!("{err}");
    }
    let code = val["exitCode"].as_i64().unwrap_or(0);
    if code != 0 {
        return Err(format!("remote command exited with status {code}").into());
    }
    Ok(())
}

fn http_base_to_ws_base(api_url: &str) -> String {
    let base = api_url.trim_end_matches('/');
    if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("ws://{base}")
    }
}

struct RawModeGuard(bool);

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

/// Opens a live WebSocket binary PTY session (`karyon exec -it`) with raw terminal mode and
/// dynamic `SIGWINCH` / `Event::Resize` `TIOCSWINSZ` propagation (Ticket 09).
pub async fn cmd_exec_interactive(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    capsule_id: &str,
    enable_tty: bool,
    command: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use futures::{SinkExt, StreamExt};
    use std::io::Write as _;
    use tokio_tungstenite::tungstenite::Message as WsMsg;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
    let mut url = reqwest::Url::parse(&format!(
        "{}/v1/capsules/{capsule_id}/pty",
        http_base_to_ws_base(api_url)
    ))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("cols", &cols.max(1).to_string());
        qp.append_pair("rows", &rows.max(1).to_string());
        if !command.is_empty() {
            qp.append_pair("cmd", &serde_json::to_string(&command)?);
        }
    }

    let mut req = url.as_str().into_client_request()?;
    req.headers_mut()
        .insert("X-Karyon-Namespace", namespace.parse()?);
    if let Some(k) = api_key {
        req.headers_mut()
            .insert("Authorization", format!("Bearer {k}").parse()?);
    }

    let (ws_stream, _) = tokio_tungstenite::connect_async(req).await?;
    let raw_enabled = if enable_tty {
        crossterm::terminal::enable_raw_mode().is_ok()
    } else {
        false
    };
    let _raw_guard = RawModeGuard(raw_enabled);

    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<WsMsg>(64);

    if raw_enabled {
        let tx_ev = in_tx.clone();
        std::thread::spawn(move || {
            while let Ok(ev) = crossterm::event::read() {
                let msg = match ev {
                    crossterm::event::Event::Resize(c, r) => Some(WsMsg::Text(
                        serde_json::json!({ "type": "resize", "cols": c, "rows": r })
                            .to_string()
                            .into(),
                    )),
                    crossterm::event::Event::Key(k) => key_event_to_bytes(k).map(|b| WsMsg::Binary(b.into())),
                    _ => None,
                };
                if let Some(m) = msg
                    && tx_ev.blocking_send(m).is_err()
                {
                    break;
                }
            }
        });
    } else {
        let tx_stdin = in_tx.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_stdin
                            .send(WsMsg::Binary(buf[..n].to_vec().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }
    drop(in_tx);

    let send_loop = async {
        while let Some(msg) = in_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ws_tx.send(WsMsg::Close(None)).await;
    };

    let recv_loop = async {
        let mut stdout = std::io::stdout();
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                WsMsg::Binary(b) => {
                    let _ = stdout.write_all(&b);
                    let _ = stdout.flush();
                }
                WsMsg::Text(t) => {
                    let _ = stdout.write_all(t.as_bytes());
                    let _ = stdout.flush();
                }
                WsMsg::Close(_) => break,
                _ => {}
            }
        }
    };

    tokio::select! {
        _ = send_loop => {},
        _ = recv_loop => {},
    }
    Ok(())
}

fn key_event_to_bytes(k: crossterm::event::KeyEvent) -> Option<Vec<u8>> {
    use crossterm::event::{KeyCode, KeyModifiers};
    match (k.code, k.modifiers) {
        (KeyCode::Char(c), m) if m.contains(KeyModifiers::CONTROL) => {
            let b = (c.to_ascii_lowercase() as u8).wrapping_sub(b'a').wrapping_add(1);
            Some(vec![b])
        }
        (KeyCode::Char(c), _) => {
            let mut buf = [0u8; 4];
            Some(c.encode_utf8(&mut buf).as_bytes().to_vec())
        }
        (KeyCode::Enter, _) => Some(vec![b'\r']),
        (KeyCode::Backspace, _) => Some(vec![0x7f]),
        (KeyCode::Tab, _) => Some(vec![b'\t']),
        (KeyCode::Esc, _) => Some(vec![0x1b]),
        (KeyCode::Up, _) => Some(b"\x1b[A".to_vec()),
        (KeyCode::Down, _) => Some(b"\x1b[B".to_vec()),
        (KeyCode::Right, _) => Some(b"\x1b[C".to_vec()),
        (KeyCode::Left, _) => Some(b"\x1b[D".to_vec()),
        _ => None,
    }
}

/// Parses `<port>` or `<local_port>:<remote_port>` for `karyon port-forward`.
pub fn parse_port_mapping(spec: &str) -> Result<(u16, u16), Box<dyn std::error::Error>> {
    if let Some((l, r)) = spec.split_once(':') {
        Ok((l.trim().parse::<u16>()?, r.trim().parse::<u16>()?))
    } else {
        let p = spec.trim().parse::<u16>()?;
        Ok((p, p))
    }
}

/// Bridges a local TCP listener (`127.0.0.1:<local_port>`) over WebSocket binary frames to
/// `/v1/capsules/{id}/port-forward?port=<remote_port>` (Ticket 09).
pub async fn cmd_port_forward(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    capsule_id: &str,
    port_spec: &str,
    bind_host: &str,
    probe_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (local_port, target_port) = parse_port_mapping(port_spec)?;
    if probe_only {
        let client = reqwest::Client::builder().no_proxy().build()?;
        let mut req = client
            .get(format!(
                "{}/v1/capsules/{capsule_id}/port-forward?port={target_port}",
                api_url.trim_end_matches('/')
            ))
            .header("X-Karyon-Namespace", namespace);
        if let Some(k) = api_key {
            req = req.bearer_auth(k);
        }
        let resp = req.send().await?;
        println!("{}", resp.text().await?);
        return Ok(());
    }

    let listener = tokio::net::TcpListener::bind(format!("{bind_host}:{local_port}")).await?;
    let bound = listener.local_addr()?;
    println!(
        "Forwarding {bound} -> capsule {capsule_id}:{target_port} via {}",
        api_url.trim_end_matches('/')
    );
    serve_port_forward_listener(
        listener,
        api_url.to_owned(),
        api_key.map(str::to_owned),
        namespace.to_owned(),
        capsule_id.to_owned(),
        target_port,
    )
    .await
}

pub async fn serve_port_forward_listener(
    listener: tokio::net::TcpListener,
    api_url: String,
    api_key: Option<String>,
    namespace: String,
    capsule_id: String,
    target_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message as WsMsg;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let ws_url = format!(
        "{}/v1/capsules/{capsule_id}/port-forward?port={target_port}",
        http_base_to_ws_base(&api_url)
    );

    loop {
        let (tcp, _peer) = listener.accept().await?;
        let url_c = ws_url.clone();
        let key_c = api_key.clone();
        let ns_c = namespace.clone();
        tokio::spawn(async move {
            let Ok(mut req) = url_c.as_str().into_client_request() else {
                return;
            };
            if let Ok(hv) = ns_c.parse() {
                req.headers_mut().insert("X-Karyon-Namespace", hv);
            }
            if let Some(k) = key_c
                && let Ok(hv) = format!("Bearer {k}").parse()
            {
                req.headers_mut().insert("Authorization", hv);
            }
            let Ok((ws, _)) = tokio_tungstenite::connect_async(req).await else {
                return;
            };
            let (mut ws_tx, mut ws_rx) = ws.split();
            let (mut tcp_rd, mut tcp_wr) = tcp.into_split();

            let up = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match tcp_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = ws_tx.send(WsMsg::Close(None)).await;
                            break;
                        }
                        Ok(n) => {
                            if ws_tx
                                .send(WsMsg::Binary(buf[..n].to_vec().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            };
            let down = async {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        WsMsg::Binary(b) if tcp_wr.write_all(&b).await.is_err() => break,
                        WsMsg::Close(_) => break,
                        _ => {}
                    }
                }
                let _ = tcp_wr.shutdown().await;
            };
            tokio::select! {
                _ = up => {},
                _ = down => {},
            }
        });
    }
}

fn build_api_client(ca_cert: Option<&Path>) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let mut builder = reqwest::Client::builder().no_proxy();
    if let Some(path) = ca_cert {
        let bytes = std::fs::read(path)
            .map_err(|error| format!("cannot read CA certificate {}: {error}", path.display()))?;
        // With rustls, from_der may defer validation until the client is built.
        let cert = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
            reqwest::Certificate::from_pem(&bytes)?
        } else {
            reqwest::Certificate::from_der(&bytes)
                .or_else(|_| reqwest::Certificate::from_pem(&bytes))?
        };
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder.build()?)
}

async fn send_control_request(
    mut request: reqwest::RequestBuilder,
    api_key: Option<&str>,
) -> Result<reqwest::Response, Box<dyn std::error::Error>> {
    if let Some(key) = api_key {
        request = request.bearer_auth(key);
    }
    let response = request.send().await?;
    let status = response.status();
    if !status.is_success() {
        let message = response.text().await?;
        return Err(format!("Control API error ({status}): {message}").into());
    }
    Ok(response)
}

#[derive(serde::Deserialize)]
struct AuditExport {
    events: Vec<GovernanceAuditEvent>,
    checkpoint: Option<AuditChainCheckpoint>,
}

impl AuditExport {
    fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let bytes = std::fs::read(path)?;
        if bytes.trim_ascii_start().starts_with(b"[") {
            Ok(Self {
                events: serde_json::from_slice(&bytes)?,
                checkpoint: None,
            })
        } else {
            Ok(serde_json::from_slice(&bytes)?)
        }
    }

    async fn fetch(api: ClusterApiArgs) -> Result<Self, Box<dyn std::error::Error>> {
        let client = build_api_client(api.ca_cert.as_deref())?;
        let url = format!("{}/v1/audit", api.api_url.trim_end_matches('/'));
        let mut cursor = 0;
        let mut events = Vec::new();
        let mut checkpoint = None;
        loop {
            let request = client.get(format!("{url}?after_seq={cursor}&limit=1000&verify=false"));
            let page: Self = send_control_request(request, api.api_key.as_deref())
                .await?
                .json()
                .await?;
            if cursor == 0 {
                checkpoint = page.checkpoint;
            } else if page.checkpoint != checkpoint {
                return Err(
                    "audit checkpoint changed during pagination, retry verification".into(),
                );
            }
            let Some(last) = page.events.last() else {
                break;
            };
            if last.seq <= cursor {
                return Err("audit pagination did not advance".into());
            }
            cursor = last.seq;
            events.extend(page.events);
        }
        Ok(Self { events, checkpoint })
    }

    fn verify(&self) -> Result<&str, String> {
        // Reject an overflowing successor before passing untrusted sequence numbers to Control.
        if self.events.windows(2).any(|pair| pair[0].seq == u64::MAX) {
            return Err("audit sequence overflow".into());
        }
        verify_audit_chain_from_checkpoint(&self.events, self.checkpoint.as_ref())?;
        Ok(self
            .events
            .last()
            .map(|event| event.entry_hash.as_str())
            .or_else(|| {
                self.checkpoint
                    .as_ref()
                    .map(|cp| cp.checkpoint_hash.as_str())
            })
            .unwrap_or(GENESIS_AUDIT_HASH))
    }
}

pub(super) async fn cmd_audit(action: AuditCmd) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        AuditCmd::List {
            limit,
            after_seq,
            json,
            api,
        } => {
            let mut request = build_api_client(api.ca_cert.as_deref())?
                .get(format!("{}/v1/audit", api.api_url.trim_end_matches('/')))
                .query(&[("limit", limit)]);
            if let Some(seq) = after_seq {
                request = request.query(&[("after_seq", seq)]);
            }
            let page: serde_json::Value = send_control_request(request, api.api_key.as_deref())
                .await?
                .json()
                .await?;
            if json {
                println!("{page}");
            } else {
                println!("{page:#}");
            }
        }
        AuditCmd::Verify { file, api } => {
            let export = match file {
                Some(path) => AuditExport::from_file(&path)?,
                None => AuditExport::fetch(api).await?,
            };
            let head = export.verify()?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "VERIFIED", "eventCount": export.events.len(), "headHash": head
                })
            );
        }
    }
    Ok(())
}

pub(super) async fn cmd_budget(action: BudgetCmd) -> Result<(), Box<dyn std::error::Error>> {
    let api = match &action {
        BudgetCmd::Create { api, .. } | BudgetCmd::Get { api, .. } => api,
    };
    let client = build_api_client(api.ca_cert.as_deref())?;
    let mut url = reqwest::Url::parse(&format!(
        "{}/v1/budget-pools",
        api.api_url.trim_end_matches('/')
    ))?;
    let request = match &action {
        BudgetCmd::Create {
            pool_id,
            max_cost_micro_usd,
            pricing_version,
            namespace,
            ..
        } => {
            let spec = BudgetPoolSpec {
                pool_id: BudgetPoolId::new(pool_id),
                namespace: Namespace::new(namespace),
                max_cost_micro_usd: *max_cost_micro_usd,
                pricing_version: pricing_version
                    .clone()
                    .unwrap_or_else(|| PricingCatalog::default_catalog().version),
            };
            client
                .post(url)
                .header("X-Karyon-Namespace", namespace)
                .json(&spec)
        }
        BudgetCmd::Get { pool_id, .. } => {
            url.path_segments_mut()
                .map_err(|_| "invalid API URL")?
                .push(pool_id);
            client.get(url)
        }
    };
    let result: serde_json::Value = send_control_request(request, api.api_key.as_deref())
        .await?
        .json()
        .await?;
    println!("{result:#}");
    Ok(())
}

struct ClusterMemberApi {
    client: reqwest::Client,
    members_url: String,
    api_key: Option<String>,
}

impl ClusterMemberApi {
    fn new(args: ClusterApiArgs) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            client: build_api_client(args.ca_cert.as_deref())?,
            members_url: format!("{}/v1/cluster/members", args.api_url.trim_end_matches('/')),
            api_key: args.api_key,
        })
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<ClusterMembersStatus, Box<dyn std::error::Error>> {
        Ok(send_control_request(request, self.api_key.as_deref())
            .await?
            .json()
            .await?)
    }

    async fn list(&self) -> Result<ClusterMembersStatus, Box<dyn std::error::Error>> {
        self.send(self.client.get(&self.members_url)).await
    }

    async fn upsert(
        &self,
        raft_id: u64,
        rpc_addr: Option<&str>,
        role: ClusterMemberRole,
        replace_raft_id: Option<u64>,
        wait_caught_up: bool,
        timeout_ms: u64,
    ) -> Result<ClusterMembersStatus, Box<dyn std::error::Error>> {
        let mut body = serde_json::json!({
            "raftId": raft_id,
            "rpcAddr": rpc_addr,
            "role": role,
            "waitCaughtUp": wait_caught_up,
            "timeoutMs": timeout_ms,
        });
        if let Some(remove_id) = replace_raft_id {
            body["replaceRaftId"] = remove_id.into();
        }
        self.send(self.client.post(&self.members_url).json(&body))
            .await
    }

    async fn remove(
        &self,
        raft_id: u64,
    ) -> Result<ClusterMembersStatus, Box<dyn std::error::Error>> {
        self.send(
            self.client
                .delete(format!("{}/{raft_id}", self.members_url)),
        )
        .await
    }

    async fn replace(
        &self,
        remove_id: u64,
        add_id: u64,
        rpc_addr: &str,
        timeout_ms: u64,
    ) -> Result<ClusterMembersStatus, Box<dyn std::error::Error>> {
        let addr = rpc_addr.trim();
        if remove_id == 0 || add_id == 0 || remove_id == add_id {
            return Err("replacement requires two distinct, positive Raft IDs".into());
        }
        if addr.is_empty() {
            return Err("--rpc-addr must contain the replacement member's Raft RPC address".into());
        }
        let status = self.list().await?;
        let old = status
            .members
            .iter()
            .find(|member| member.raft_id == remove_id);
        if let Some(new) = status
            .members
            .iter()
            .find(|member| member.raft_id == add_id)
        {
            if new.rpc_addr != addr {
                return Err(
                    format!("Raft member {add_id} has RPC address {}", new.rpc_addr).into(),
                );
            }
            if new.role == ClusterMemberRole::Voter {
                if old.is_none() {
                    return Ok(status);
                }
                return self.remove(remove_id).await;
            }
        }
        let old = old.ok_or_else(|| format!("Raft member {remove_id} not found"))?;
        self.upsert(
            add_id,
            Some(addr),
            ClusterMemberRole::Learner,
            None,
            true,
            timeout_ms,
        )
        .await?;
        let replace_voter = (old.role == ClusterMemberRole::Voter).then_some(remove_id);
        let promoted = self
            .upsert(
                add_id,
                Some(addr),
                ClusterMemberRole::Voter,
                replace_voter,
                true,
                timeout_ms,
            )
            .await?;
        if replace_voter.is_some() {
            return Ok(promoted);
        }
        self.remove(remove_id).await
    }
}

pub(super) async fn cmd_cluster_member(
    action: ClusterMemberCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    let status = match action {
        ClusterMemberCmd::List { api } => ClusterMemberApi::new(api)?.list().await?,
        ClusterMemberCmd::Add {
            raft_id,
            rpc_addr,
            no_wait,
            timeout_ms,
            api,
        } => {
            ClusterMemberApi::new(api)?
                .upsert(
                    raft_id,
                    Some(&rpc_addr),
                    ClusterMemberRole::Learner,
                    None,
                    !no_wait,
                    timeout_ms,
                )
                .await?
        }
        ClusterMemberCmd::Promote {
            raft_id,
            rpc_addr,
            no_wait,
            timeout_ms,
            api,
        } => {
            ClusterMemberApi::new(api)?
                .upsert(
                    raft_id,
                    rpc_addr.as_deref(),
                    ClusterMemberRole::Voter,
                    None,
                    !no_wait,
                    timeout_ms,
                )
                .await?
        }
        ClusterMemberCmd::Remove { raft_id, api } => {
            ClusterMemberApi::new(api)?.remove(raft_id).await?
        }
        ClusterMemberCmd::Replace {
            remove_raft_id,
            add_raft_id,
            rpc_addr,
            timeout_ms,
            api,
        } => {
            ClusterMemberApi::new(api)?
                .replace(remove_raft_id, add_raft_id, &rpc_addr, timeout_ms)
                .await?
        }
    };
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

async fn api_json_request(
    method: reqwest::Method,
    api_url: &str,
    path: &str,
    api_key: Option<&str>,
    namespace: &str,
    body: Option<serde_json::Value>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut req = build_api_client(None)?
        .request(method, format!("{}{}", api_url.trim_end_matches('/'), path))
        .header("X-Karyon-Namespace", namespace);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let text = send_control_request(req, api_key).await?.text().await?;
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) {
        Ok(serde_json::to_string_pretty(&parsed)?)
    } else {
        Ok(text)
    }
}

pub async fn cmd_job_list_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(reqwest::Method::GET, api_url, "/v1/jobs", api_key, namespace, None).await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_job_get_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    job_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::GET,
        api_url,
        &format!("/v1/jobs/{job_id}"),
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_job_submit_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
    let out = api_json_request(
        reqwest::Method::POST,
        api_url,
        "/v1/jobs",
        api_key,
        namespace,
        Some(payload),
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_job_artifacts_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    job_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::GET,
        api_url,
        &format!("/v1/jobs/{job_id}/archive"),
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_approvals_list_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    job_id: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = match job_id {
        Some(j) => format!("/v1/approvals?jobId={j}"),
        None => "/v1/approvals".to_owned(),
    };
    let out = api_json_request(reqwest::Method::GET, api_url, &path, api_key, namespace, None).await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_approvals_approve_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    approval_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::POST,
        api_url,
        &format!("/v1/approvals/{approval_id}/approve"),
        api_key,
        namespace,
        Some(serde_json::json!({})),
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_approvals_deny_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    approval_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::POST,
        api_url,
        &format!("/v1/approvals/{approval_id}/deny"),
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_service_list_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::GET,
        api_url,
        "/v1/services",
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_service_get_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    service_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = api_json_request(
        reqwest::Method::GET,
        api_url,
        &format!("/v1/services/{service_id}"),
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_service_create_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    file: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
    let out = api_json_request(
        reqwest::Method::POST,
        api_url,
        "/v1/services",
        api_key,
        namespace,
        Some(payload),
    )
    .await?;
    println!("{out}");
    Ok(())
}

pub async fn cmd_service_delete_api(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    service_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = api_json_request(
        reqwest::Method::DELETE,
        api_url,
        &format!("/v1/services/{service_id}"),
        api_key,
        namespace,
        None,
    )
    .await?;
    println!("{{\"deleted\":\"{service_id}\"}}");
    Ok(())
}

pub fn cmd_job_list(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let jobs_dir = state_dir.join("job-archives");
    let mut jobs = Vec::new();
    if jobs_dir.is_dir() {
        for entry in std::fs::read_dir(&jobs_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let job_id = entry.file_name().to_string_lossy().into_owned();
                let manifest = entry.path().join("winner/winner.manifest.json");
                jobs.push(serde_json::json!({
                    "jobId": job_id,
                    "hasWinner": manifest.is_file(),
                }));
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&jobs)?);
    Ok(())
}

pub fn cmd_job_artifacts(state_dir: &Path, job_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = state_dir
        .join("job-archives")
        .join(job_id)
        .join("winner/winner.manifest.json");
    if !manifest.is_file() {
        return Err(format!("no archived winner manifest found for job '{job_id}'").into());
    }
    println!("{}", std::fs::read_to_string(manifest)?);
    Ok(())
}

pub fn cmd_approvals_list(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let approvals_file = state_dir.join("approvals.json");
    if approvals_file.is_file() {
        println!("{}", std::fs::read_to_string(approvals_file)?);
    } else {
        println!("[]");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ClusterApiArgs, ClusterMemberApi};
    use axum::body::Bytes;
    use axum::http::{Method, StatusCode, Uri};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn replace_only_removes_the_old_member_after_promotion() {
        const ADDR: &str = "node4:7790";
        let swap = &["list", "learner", "swap"][..];
        for (voters, learners, addr, reject, expected, success) in [
            (&[1][..], &[][..], ADDR, None, &["list"][..], false),
            (&[1, 4], &[], ADDR, None, &["list"], true),
            (&[1, 3, 4], &[], "other:7790", None, &["list"], false),
            (&[1, 3, 4], &[], ADDR, None, &["list", "remove"], true),
            (
                &[1, 3],
                &[],
                ADDR,
                Some("learner"),
                &["list", "learner"],
                false,
            ),
            (&[1, 3], &[], ADDR, Some("swap"), swap, false),
            (&[1, 3], &[], ADDR, None, swap, true),
            (&[1, 3], &[4], ADDR, None, swap, true),
            (
                &[1],
                &[3],
                ADDR,
                None,
                &["list", "learner", "voter", "remove"],
                true,
            ),
        ] {
            let members: Vec<_> = voters
                .iter()
                .chain(learners)
                .map(|id| {
                    json!({
                        "raftId": id, "rpcAddr": format!("node{id}:7790"),
                        "role": if voters.contains(id) { "voter" } else { "learner" },
                        "isLeader": *id == 1, "isSelf": *id == 1
                    })
                })
                .collect();
            let status = json!({
                "clusterId": "cls_test", "clusterName": "test", "selfRaftId": 1, "currentTerm": 1,
                "leaderId": 1, "voters": voters, "learners": learners, "members": members
            });
            let calls = Arc::new(Mutex::new(Vec::new()));
            let recorded = calls.clone();
            let router = Router::new().fallback(move |method: Method, uri: Uri, body: Bytes| {
                let status = status.clone();
                let recorded = recorded.clone();
                async move {
                    let step = match (method, uri.path()) {
                        (Method::GET, "/v1/cluster/members") => "list".to_owned(),
                        (Method::DELETE, "/v1/cluster/members/3") => "remove".to_owned(),
                        (Method::POST, "/v1/cluster/members") => {
                            let request: Value = serde_json::from_slice(&body).expect("POST JSON");
                            assert_eq!(request["raftId"], 4);
                            assert_eq!(request["rpcAddr"], "node4:7790");
                            assert_eq!(request["waitCaughtUp"], true);
                            assert_eq!(request["timeoutMs"], 30_000);
                            if let Some(old_id) = request.get("replaceRaftId") {
                                assert_eq!(old_id.as_u64(), Some(3));
                                assert_eq!(request["role"], "voter");
                                "swap".to_owned()
                            } else {
                                request["role"].as_str().expect("member role").to_owned()
                            }
                        }
                        (method, path) => format!("{method} {path}"),
                    };
                    let code = if Some(step.as_str()) == reject {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::OK
                    };
                    recorded.lock().expect("request log").push(step);
                    (code, Json(status))
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let server_addr = listener.local_addr().expect("local address");
            let server = tokio::spawn(async move { axum::serve(listener, router).await });
            let api = ClusterMemberApi::new(ClusterApiArgs {
                api_url: format!("http://{server_addr}"),
                api_key: None,
                ca_cert: None,
            })
            .expect("API client");
            let result = api.replace(3, 4, addr, 30_000).await;
            server.abort();
            assert_eq!(result.is_ok(), success);
            assert_eq!(calls.lock().expect("request log").as_slice(), expected);
        }
    }
}
