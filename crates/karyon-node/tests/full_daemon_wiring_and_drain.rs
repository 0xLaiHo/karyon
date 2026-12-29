#![cfg(target_os = "linux")]

#[path = "../../karyon-control/tests/support/daemon_cluster.rs"]
mod daemon_cluster;

use daemon_cluster::{DaemonCluster, IMAGE};
use karyon_control::AcquireApiResponse;
use karyon_schema::{CapabilityGrant, CapsuleSpec, GitGrantScope, GrantScope};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, timeout};

async fn guest(c: &DaemonCluster, cap: &AcquireApiResponse, command: &[&str]) -> String {
    let resp = c
        .client
        .post(format!(
            "{}/v1/capsules/{}/exec",
            c.base, cap.record.capsule_id
        ))
        .json(&json!({"command":command}))
        .send()
        .await
        .expect("exec");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("exec result");
    assert!(
        status.is_success(),
        "guest exec {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    let result: karyon_control::ExecApiResponse =
        serde_json::from_slice(&bytes).expect("exec response");
    assert_eq!(result.exit_code, 0, "guest command: {}", result.stderr);
    result.stdout
}

fn run(cmd: &mut Command) -> Vec<u8> {
    let output = cmd.output().expect("spawn command");
    assert!(
        output.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

async fn acquire(c: &DaemonCluster) -> AcquireApiResponse {
    let response = c
        .client
        .post(format!("{}/v1/capsules", c.base))
        .json(&CapsuleSpec::minimal_for_test(IMAGE))
        .send()
        .await
        .expect("Acquire");
    let status = response.status();
    let bytes = response.bytes().await.expect("Acquire body");
    assert!(
        status.is_success(),
        "Acquire {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("Capsule")
}

fn setup_git(dir: &Path, state: &Path) -> (String, Vec<u8>) {
    let repo = dir.join("remote.git");
    run(Command::new("git").args(["init", "--bare"]).arg(&repo));
    let work = dir.join("git-fixture");
    run(Command::new("git").arg("init").arg(&work));
    run(Command::new("git").current_dir(&work).args([
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "seed",
    ]));
    run(Command::new("git")
        .current_dir(&work)
        .arg("push")
        .arg(&repo)
        .arg("HEAD:refs/heads/main"));
    fs::write(
        state.join("git-remotes.json"),
        serde_json::to_vec(&json!({"team/repo":repo})).expect("config"),
    )
    .expect("remote config");
    let oid = String::from_utf8(run(Command::new("git")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])))
    .expect("oid");
    let pack = run(Command::new("git")
        .current_dir(work)
        .args(["pack-objects", "--stdout"])
        .stdin(Stdio::null()));
    (oid.trim().to_owned(), pack)
}

async fn scoped_git(c: &DaemonCluster, capsule: &AcquireApiResponse, oid: &str, pack: &[u8]) {
    let cap = &capsule.record;
    let grant = CapabilityGrant {
        grant_id: "grant-wave4".into(),
        capsule_id: cap.capsule_id.clone(),
        namespace: cap.namespace.clone(),
        capability_id: "git.push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "team/repo".into(),
            ref_patterns: vec!["refs/heads/fix/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: cap.epoch,
        created_at_ms: 0,
        expires_at_ms: None,
        revoked: false,
    };
    c.client
        .post(format!("{}/v1/capsules/{}/grants", c.base, cap.capsule_id))
        .json(&grant)
        .send()
        .await
        .expect("grant")
        .error_for_status()
        .expect("grant installed");
    for (branch, expected) in [("refs/heads/outside", 403), ("refs/heads/fix/wave4", 200)] {
        let payload = karyon_hub::encode_receive_pack_request(
            &[("0000000000000000000000000000000000000000", oid, branch)],
            pack,
        );
        c.client
            .put(format!(
                "{}/v1/capsules/{}/files?path=push.pack",
                c.base, cap.capsule_id
            ))
            .body(payload)
            .send()
            .await
            .expect("stage pack")
            .error_for_status()
            .expect("pack staged");
        let output = guest(
            c,
            capsule,
            &[
                "/usr/bin/curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--unix-socket",
                "/run/karyon/hub.sock",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "--data-binary",
                "@/workspace/push.pack",
                "http://localhost/v1/git/team/repo/git-receive-pack",
            ],
        )
        .await;
        assert_eq!(output.trim(), expected.to_string());
    }
    let refs =
        karyon_hub::run_git_ls_remote(&c.dir.path().join("remote.git")).expect("trusted ls-remote");
    assert_eq!(
        refs.get("refs/heads/fix/wave4").map(String::as_str),
        Some(oid)
    );
    assert!(!refs.contains_key("refs/heads/outside"));
}

async fn has_taint(c: &DaemonCluster, id: &str, taint: &str) -> bool {
    c.client
        .get(format!("{}/v1/nodes", c.base))
        .send()
        .await
        .expect("Nodes")
        .json::<Value>()
        .await
        .expect("Node capacities")["capacities"]
        .as_array()
        .expect("capacities")
        .iter()
        .any(|n| {
            n["nodeId"] == id
                && n["taints"]
                    .as_array()
                    .is_some_and(|t| t.iter().any(|v| v == taint))
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_lease_closes_broker_and_hub_and_freezes_the_live_shim() {
    let mut cluster = DaemonCluster::new().await;
    cluster.start_node("fence-node", &[]).await;
    let capsule = acquire(&cluster).await;
    let id = &capsule.record.capsule_id.0;
    let cgroup = Path::new("/sys/fs/cgroup")
        .join(karyon_substrate::DEFAULT_CGROUP_SLICE)
        .join(id);
    assert!(
        fs::read_to_string(cgroup.join("cgroup.events"))
            .expect("cgroup")
            .contains("populated 1")
    );
    let sockets = cluster.dir.path().join("fence-node/run/capsules").join(id);
    run(Command::new(&cluster.bin).args([
        "node",
        "cordon",
        "fence-node",
        "--server",
        &cluster.base,
        "--api-key",
        daemon_cluster::ADMIN_KEY,
    ]));
    cluster.start_node("restart-node", &[]).await;
    let orphan = acquire(&cluster).await;
    assert_eq!(orphan.record.node_id.0, "restart-node");
    let orphan_id = &orphan.record.capsule_id;
    let orphan_cgroup = cgroup.parent().expect("slice").join(&orphan_id.0);
    let old_shim_pids = fs::read_to_string(orphan_cgroup.join("cgroup.procs")).expect("old shim pids");
    assert!(!old_shim_pids.trim().is_empty());
    guest(&cluster, &orphan, &["/bin/sh", "-c", "printf saved > /workspace/original"]).await;
    let fork = cluster.client.post(format!("{}/v1/capsules/{orphan_id}/fork-many", cluster.base))
        .header("Idempotency-Key", "retained-disk-cut")
        .json(&json!({"parentId":orphan_id, "count":1, "timeoutMs":5000}))
        .send().await.unwrap().error_for_status().unwrap()
        .json::<karyon_schema::ForkManyOutcome>().await.unwrap();
    assert!(fork.children[0].ready);
    let child_id = &fork.children[0].child_id;
    assert_eq!(fork.children[0].budget_pool_id, orphan.record.budget_pool_id);
    cluster.client.put(format!("{}/v1/capsules/{child_id}/files?path=original",cluster.base))
        .body("child-write").send().await.unwrap().error_for_status().unwrap();
    cluster.kill_node("restart-node");
    cluster.suspend_control(true);
    timeout(Duration::from_secs(24), async {
        while !karyon_node::parse_cgroup_events_frozen(
            &fs::read_to_string(cgroup.join("cgroup.events")).expect("cgroup events"),
        ) {
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect("Lease fencer to confirm frozen 1");
    let broker = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(sockets.join("llm.sock"))
        .build()
        .expect("Broker");
    let hub = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(sockets.join("hub.sock"))
        .build()
        .expect("Hub");
    assert_eq!(
        broker
            .post("http://localhost/v1/chat/completions")
            .bearer_auth(&capsule.capsule_token)
            .json(&json!({}))
            .send()
            .await
            .expect("fenced Broker")
            .status(),
        503
    );
    assert_eq!(
        hub.get("http://localhost/v1/capabilities")
            .send()
            .await
            .expect("fenced Hub")
            .status(),
        503
    );
    cluster.suspend_control(false);
    let deadline = karyon_substrate::NodeOperationalJournal::open(
        &cluster.dir.path().join("restart-node/node-journal.sqlite"),
    )
    .expect("Node journal")
    .runtime_lease()
    .expect("persisted Lease")
    .expect("issued Lease")
    .1;
    let now = karyon_schema::Clock::now_ms(&karyon_schema::SystemClock);
    sleep(Duration::from_millis(
        deadline.saturating_sub(now).max(0) as u64 + 10,
    ))
    .await;
    cluster.start_node("restart-node", &[]).await;
    for (target, expected) in [(orphan_id, "saved"), (child_id, "child-write")] {
        timeout(Duration::from_secs(30), async {
            loop {
                let response = cluster.client.get(format!("{}/v1/capsules/{target}/files?path=original",cluster.base))
                    .send().await.expect("read retained workspace");
                if response.status().is_success() {
                    assert_eq!(response.bytes().await.unwrap().as_ref(), expected.as_bytes());
                    break
                }
                sleep(Duration::from_millis(100)).await;
            }
        }).await.expect("Control must authorize the original branch before exposing its bytes");
    }
    cluster.client.post(format!("{}/v1/capsules/{child_id}/release",cluster.base))
        .send().await.unwrap().error_for_status().unwrap();
    let new_shim_pids=fs::read_to_string(orphan_cgroup.join("cgroup.procs")).expect("replacement shim");
    assert!(!new_shim_pids.trim().is_empty());
    assert!(!old_shim_pids.lines().any(|pid|new_shim_pids.lines().any(|new|new==pid)));
    assert!(karyon_node::parse_cgroup_events_frozen(
        &fs::read_to_string(cgroup.join("cgroup.events")).expect("old cgroup still fenced")
    ),"a renewed lease alone must not thaw the old process tree");
    cluster
        .client
        .post(format!("{}/v1/capsules/{orphan_id}/release", cluster.base))
        .send()
        .await
        .expect("release stale branch")
        .error_for_status()
        .expect("release orphan");
    assert!(!orphan_cgroup.exists());
    cluster
        .client
        .post(format!("{}/v1/capsules/{id}/release", cluster.base))
        .send()
        .await
        .expect("release")
        .error_for_status()
        .expect("release frozen Capsule");
    assert!(!cgroup.exists(), "release left a fenced cgroup");
}

async fn budget_pool(c: &DaemonCluster, binding: &Value) -> String {
    let id = binding["capsuleId"].as_str().expect("bound Capsule");
    c.client
        .get(format!("{}/v1/capsules/{id}", c.base))
        .send()
        .await
        .expect("Capsule")
        .error_for_status()
        .expect("Capsule record")
        .json::<Value>()
        .await
        .expect("Capsule JSON")["budgetPoolId"]
        .as_str()
        .expect("Budget Pool")
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_broker_hub_pressure_and_service_drain() {
    let mut c = DaemonCluster::new().await;
    c.with_guest_curl();
    let state = c.dir.path().join("node-1");
    fs::create_dir_all(&state).expect("Node state");
    // A bounded filesystem lets the real statvfs sampler observe pressure without filling the host.
    run(Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=128m", "tmpfs"])
        .arg(&state));
    let (oid, pack) = setup_git(c.dir.path(), &state);
    run(Command::new(&c.bin)
        .args([
            "auth",
            "add",
            "wave4",
            "--provider",
            "openai",
            "--secret",
            "fixture-upstream-key",
            "--state-dir",
        ])
        .arg(&state));
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream");
    let url = format!("http://{}", upstream.local_addr().expect("upstream addr"));
    let app=axum::Router::new().route("/v1/chat/completions",axum::routing::post(|headers:axum::http::HeaderMap|async move {
        assert_eq!(headers.get("authorization").and_then(|h| h.to_str().ok()),Some("Bearer fixture-upstream-key"));
        ([("content-type","text/event-stream")],"data: {\"model\":\"gpt-4o\",\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n")
    }));
    let server = tokio::spawn(async move {
        axum::serve(upstream, app).await.expect("upstream HTTP");
    });
    c.start_node(
        "node-1",
        &[
            ("KARYON_LLM_UPSTREAM", &url),
            ("KARYON_LLM_CREDENTIAL", "wave4"),
        ],
    )
    .await;
    let capsule = acquire(&c).await;
    let sockets = state
        .join("run/capsules")
        .join(&capsule.record.capsule_id.0);
    let llm = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(sockets.join("llm.sock"))
        .build()
        .expect("Broker client");
    let response = llm
        .post("http://localhost/v1/chat/completions")
        .bearer_auth(&capsule.capsule_token)
        .json(&json!({"model":"gpt-4o","stream":true,"messages":[]}))
        .send()
        .await
        .expect("Broker stream");
    let status = response.status();
    let body = response.text().await.expect("stream body");
    assert!(
        status.is_success() && body.contains("[DONE]") && !body.contains("fixture-upstream-key"),
        "Broker {status}: {body}"
    );
    let body = guest(&c,&capsule,&["/bin/sh","-c",r#"IFS= read -r token < /run/karyon/capsule.token
exec /usr/bin/curl --silent --show-error --fail --max-time 5 --noproxy '*' -H "Authorization: Bearer $token" -H "Content-Type: application/json" --data '{"model":"gpt-4o","stream":true}' http://198.18.0.1/v1/chat/completions"#]).await;
    assert!(body.contains("[DONE]") && !body.contains("fixture-upstream-key"));
    scoped_git(&c, &capsule, &oid, &pack).await;
    c.create_service("drain", 60_000).await;
    c.alert("drain", "one").await;
    let old = c
        .wait_binding("drain", |b| b["nodeId"] == "node-1" && b["ackSeq"] == 1)
        .await;
    c.start_node("node-2", &[]).await;
    let stat = rustix::fs::statvfs(&state).expect("Node filesystem");
    let bytes = (stat.f_bavail - stat.f_blocks * 7 / 100) * stat.f_frsize;
    let fill = state.join("pressure.bin");
    run(Command::new("fallocate")
        .arg("-l")
        .arg(bytes.to_string())
        .arg(&fill));
    timeout(Duration::from_secs(8), async {
        while !has_taint(&c, "node-1", "DiskPressure").await {
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect("automatic DiskPressure taint");
    let scheduled = acquire(&c).await;
    assert_eq!(scheduled.record.node_id.0, "node-2");
    fs::remove_file(fill).expect("release pressure");
    timeout(Duration::from_secs(8), async {
        while has_taint(&c, "node-1", "DiskPressure").await {
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect("watermark recovery");
    assert!(
        c.netns_fd_count("node-1") > 1,
        "production WarmPool populated"
    );
    run(Command::new(&c.bin).args([
        "node",
        "drain",
        "node-1",
        "--server",
        &c.base,
        "--api-key",
        daemon_cluster::ADMIN_KEY,
        "--grace-timeout",
        "30",
    ]));
    c.alert("drain", "two").await;
    let new = c
        .wait_binding("drain", |b| b["nodeId"] == "node-2" && b["ackSeq"] == 2)
        .await;
    assert!(
        new["epoch"].as_u64().expect("replacement Epoch")
            > old["epoch"].as_u64().expect("first Epoch")
    );
    assert_eq!(budget_pool(&c, &old).await, budget_pool(&c, &new).await);
    assert!(has_taint(&c, "node-1", "Cordoned").await);
    assert_eq!(
        c.netns_fd_count("node-1"),
        1,
        "drain left standby namespace descriptors"
    );
    c.kill_node("node-1");
    c.start_node("node-1", &[]).await;
    assert_eq!(
        c.netns_fd_count("node-1"),
        1,
        "restarted drained Node replenished standbys"
    );
    run(Command::new(&c.bin).args([
        "node",
        "uncordon",
        "node-1",
        "--server",
        &c.base,
        "--api-key",
        daemon_cluster::ADMIN_KEY,
    ]));
    timeout(Duration::from_secs(4), async {
        while c.netns_fd_count("node-1") <= 1 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("uncordoned Node refills WarmPool");
    c.client
        .delete(format!("{}/v1/services/drain", c.base))
        .send()
        .await
        .expect("delete")
        .error_for_status()
        .expect("release service");
    c.client
        .post(format!(
            "{}/v1/capsules/{}/release",
            c.base, scheduled.record.capsule_id
        ))
        .send()
        .await
        .expect("release")
        .error_for_status()
        .expect("clean release");
    server.abort();
}
