//! Real, rootful server and Node processes for the Wave 4 Linux acceptance tests.
#[path = "karyon_binary.rs"]
pub(crate) mod binary;
use ring::hmac;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::Duration,
};
use tokio::time::{Instant, sleep};

pub const IMAGE: &str = "local/wave4:1";
pub const ADMIN_KEY: &str = "wave4-integration-admin-key";
const SECRET: &str = "wave4-integration-webhook-secret";
fn append(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8], mode: u32) {
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(mode);
    h.set_cksum();
    builder.append_data(&mut h, name, data).expect("tar entry");
}
pub(crate) fn write_image(path: &Path, binaries: &[&str]) {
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

pub struct DaemonCluster {
    pub dir: tempfile::TempDir,
    pub base: String,
    pub client: reqwest::Client,
    pub bin: PathBuf,
    tunnel: String,
    server: Child,
    nodes: BTreeMap<String, Child>,
}
#[allow(dead_code)] // shared fixture compiled separately by both acceptance tests
impl DaemonCluster {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir_in("/tmp").expect("Linux-native test state");
        let bin = binary::karyon_binary();
        write_image(&dir.path().join("image.tar"), &["/bin/sh"]);
        let listeners = (0..2)
            .map(|_| TcpListener::bind("127.0.0.1:0").expect("port"))
            .collect::<Vec<_>>();
        let http = listeners[0].local_addr().expect("addr").to_string();
        let tunnel = listeners[1].local_addr().expect("addr").to_string();
        drop(listeners);
        let log = fs::File::create(dir.path().join("server.log")).expect("log");
        let server = Command::new(&bin)
            .args([
                "server",
                "--http-listen",
                &http,
                "--tunnel-listen",
                &tunnel,
                "--raft-listen",
                "127.0.0.1:0",
                "--tls-dir",
            ])
            .arg(dir.path().join("tls"))
            .arg("--state-dir")
            .arg(dir.path().join("server"))
            .args(["--api-key", ADMIN_KEY])
            .env_remove("KARYON_API_KEY")
            .env("TOKIO_WORKER_THREADS", "4")
            .stdout(log.try_clone().expect("log"))
            .stderr(log)
            .spawn()
            .expect("start karyon server");
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("Bearer {ADMIN_KEY}"))
                .expect("auth header"),
        );
        let mut cluster = Self {
            dir,
            base: format!("http://{http}"),
            client: reqwest::Client::builder()
                .no_proxy()
                .default_headers(default_headers)
                .build()
                .expect("loopback client"),
            bin,
            tunnel,
            server,
            nodes: BTreeMap::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if cluster
                .client
                .get(format!("{}/v1/health", cluster.base))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            assert!(
                Instant::now() < deadline
                    && cluster.server.try_wait().expect("server status").is_none(),
                "server startup: {}",
                cluster.log("server")
            );
            sleep(Duration::from_millis(40)).await;
        }
        cluster
    }

    pub fn log(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(format!("{name}.log"))).unwrap_or_default()
    }

    pub fn with_guest_curl(&self) {
        write_image(
            &self.dir.path().join("image.tar"),
            &["/bin/sh", "/usr/bin/curl"],
        );
    }

    pub async fn start_node(&mut self, id: &str, env: &[(&str, &str)]) {
        let state = self.dir.path().join(id);
        if !state.join("oci-cas").exists() {
            let import = Command::new(&self.bin)
                .args(["image", "load"])
                .arg(self.dir.path().join("image.tar"))
                .args(["--image-ref", IMAGE, "--state-dir"])
                .arg(&state)
                .env("TOKIO_WORKER_THREADS", "2")
                .output()
                .expect("image load");
            assert!(
                import.status.success(),
                "image load: {}",
                String::from_utf8_lossy(&import.stderr)
            );
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.path().join(format!("{id}.log")))
            .expect("node log");
        let child = Command::new(&self.bin)
            .args([
                "node",
                "--node-id",
                id,
                "--server-addr",
                &self.tunnel,
                "--tls-dir",
            ])
            .arg(self.dir.path().join("tls"))
            .arg("--state-dir")
            .arg(&state)
            .env("TOKIO_WORKER_THREADS", "4")
            .envs(env.iter().copied())
            .stdout(log.try_clone().expect("log"))
            .stderr(log)
            .spawn()
            .expect("start karyon node");
        assert!(self.nodes.insert(id.into(), child).is_none());
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            let response = self
                .client
                .get(format!("{}/v1/nodes", self.base))
                .send()
                .await
                .expect("nodes")
                .json::<Value>()
                .await
                .expect("node list");
            if response["capacities"].as_array().is_some_and(|caps| {
                caps.iter()
                    .any(|c| c["nodeId"] == id && c["online"] == true)
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline
                    && self
                        .nodes
                        .get_mut(id)
                        .expect("node")
                        .try_wait()
                        .expect("status")
                        .is_none(),
                "Node {id} startup: {} ({response})",
                self.log(id)
            );
            sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn stop_node(&self, id: &str) {
        let child = &self.nodes[id];
        // SAFETY: the signal is addressed to this fixture's live child.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGSTOP) }, 0);
    }

    pub fn suspend_control(&self, suspend: bool) {
        let signal = if suspend {
            libc::SIGSTOP
        } else {
            libc::SIGCONT
        };
        // SAFETY: the signal is sent only to the Control process owned by this fixture.
        assert_eq!(unsafe { libc::kill(self.server.id() as i32, signal) }, 0);
    }

    pub fn netns_fd_count(&self, id: &str) -> usize {
        let fds = Path::new("/proc")
            .join(self.nodes[id].id().to_string())
            .join("fd");
        fs::read_dir(fds)
            .expect("Node descriptors")
            .filter_map(|e| fs::read_link(e.ok()?.path()).ok())
            .filter(|p| p.to_string_lossy().starts_with("net:["))
            .count()
    }

    pub fn kill_node(&mut self, id: &str) {
        let mut child = self.nodes.remove(id).expect("owned node");
        child.kill().expect("SIGKILL node");
        child.wait().expect("reap node");
    }

    pub async fn terminate_node(&mut self, id: &str) {
        // Retain ownership in the cluster so Drop can reap a stuck Node on timeout.
        let child = self.nodes.get_mut(id).expect("owned node");
        // SAFETY: the signal is addressed to this fixture's live child.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = child.try_wait().expect("Node status") {
                assert!(status.success(), "Node {id} failed on SIGTERM: {status}");
                break;
            }
            assert!(Instant::now() < deadline, "Node {id} ignored SIGTERM");
            sleep(Duration::from_millis(20)).await;
        }
        self.nodes.remove(id);
    }

    pub async fn create_service(&self, id: &str, idle_ttl_ms: u64) {
        let deliver = r#"
[ "$$" -gt 1 ] && [ -d /proc/1 ] || exit 1
ok=0
while read -r field value rest; do
    case "$field $value" in
        "Seccomp: 2"|"Uid: 1000") ok=$((ok+1));;
    esac
done < /proc/self/status
[ "$ok" -eq 2 ] && printf '%s\n' "$1" >> /workspace/deliveries.jsonl
"#;
        let response=self.client.post(format!("{}/v1/services",self.base)).json(&json!({
            "workloadId":id,"namespace":"default","template":{"image":IMAGE,"agent":{"driver":"exec","args":["-c",deliver,"karyon-test"]}},
            "dedupKeyExpression":"payload.incident","webhookSecret":SECRET,"idleTtlMs":idle_ttl_ms
        })).send().await.expect("create service");
        let status = response.status();
        assert!(
            status.is_success(),
            "create {status}: {}",
            response.text().await.expect("body")
        );
    }
    pub async fn alert(&self, id: &str, event_id: &str) -> Value {
        self.signed_event(
            id,
            json!({"eventId":event_id,"payload":{"incident":"one","eventId":event_id}}),
        )
        .await
        .error_for_status()
        .expect("accept alert")
        .json()
        .await
        .expect("receipt")
    }
    pub async fn signed_event(&self, id: &str, event: Value) -> reqwest::Response {
        let body = serde_json::to_vec(&event).expect("alert");
        let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes()), &body);
        self.client
            .post(format!("{}/v1/services/{id}/events", self.base))
            .header(
                "X-Karyon-Signature",
                format!("sha256={}", hex::encode(signature.as_ref())),
            )
            .body(body)
            .send()
            .await
            .expect("post alert")
    }
    fn owned_cgroups(&self) -> Vec<PathBuf> {
        let mut groups = Vec::new();
        for node in fs::read_dir(self.dir.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let journal = node.path().join("node-journal.sqlite");
            if !journal.is_file() {
                continue;
            }
            let Ok(db) = rusqlite::Connection::open_with_flags(
                journal,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) else {
                continue;
            };
            let Ok(mut stmt) = db.prepare("SELECT capsule_id FROM capsules") else {
                continue;
            };
            let Ok(ids) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
                continue;
            };
            for id in ids.flatten() {
                if id.strip_prefix("cap_").is_some_and(|suffix| {
                    suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                }) {
                    groups.push(Path::new("/sys/fs/cgroup/karyon.slice").join(id));
                }
            }
        }
        groups
    }

    pub async fn assert_capsules_released(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let groups = self.owned_cgroups();
        assert!(!groups.is_empty(), "no Capsule entries in Node journals");
        loop {
            let live = groups.iter().filter(|g| g.exists()).collect::<Vec<_>>();
            if live.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "retired Capsule cgroups still present: {live:?}"
            );
            sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn wait_binding(&self, id: &str, predicate: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(50);
        loop {
            let view = self
                .client
                .get(format!("{}/v1/services/{id}", self.base))
                .send()
                .await
                .expect("get service")
                .error_for_status()
                .expect("get status")
                .json::<Value>()
                .await
                .expect("view");
            if let Some(b) = view["bindings"]
                .as_array()
                .and_then(|v| v.iter().find(|b| predicate(b)))
            {
                return b.clone();
            }
            assert!(
                Instant::now() < deadline,
                "AgentService stalled: {view} server={} nodes={:?}",
                self.log("server"),
                self.nodes.keys().map(|k| self.log(k)).collect::<Vec<_>>()
            );
            sleep(Duration::from_millis(30)).await;
        }
    }
}
impl Drop for DaemonCluster {
    fn drop(&mut self) {
        for (_, mut child) in std::mem::take(&mut self.nodes) {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = self.server.kill();
        let _ = self.server.wait();
        let root = self.dir.path();
        // A failure between Acquire and Release can leave a deliberately detached internal-shim.
        // Match its config path to this cluster's private temporary directory.
        for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            let cmd = fs::read(e.path().join("cmdline")).unwrap_or_default();
            let args = cmd
                .split(|&b| b == 0)
                .map(String::from_utf8_lossy)
                .collect::<Vec<_>>();
            if args
                .get(1)
                .is_some_and(|s| s == "internal-shim" || s == "internal-driver-worker")
                && args.iter().any(|s| Path::new(&**s).starts_with(root))
            {
                // SAFETY: PID belongs to the fixture process identified by its private path.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        let mut mounts = fs::read_to_string("/proc/self/mountinfo")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().nth(4))
            .map(PathBuf::from)
            .filter(|p| p.starts_with(root))
            .collect::<Vec<_>>();
        mounts.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for path in mounts {
            let _ = Command::new("umount").arg("-l").arg(path).status();
        }
        for group in self.owned_cgroups() {
            if let Some(cap_id) = group.file_name().and_then(|s| s.to_str()) {
                let pin_dir = Path::new("/sys/fs/bpf/karyon").join(cap_id);
                let _ = fs::remove_file(pin_dir.join("connect4_link"));
                let _ = fs::remove_file(pin_dir.join("sendmsg4_link"));
                let _ = fs::remove_dir(&pin_dir);
                let _ = fs::remove_dir("/sys/fs/bpf/karyon");
            }
            for _ in 0..50 {
                if !group.exists() || fs::remove_dir(&group).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
