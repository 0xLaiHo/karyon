#[path = "support/service_failover.rs"]
mod service_failover;

#[cfg(target_os = "linux")]
mod distributed_job {
    use crate::service_failover::daemon_cluster::binary::karyon_binary;
    use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
    use karyon_control::{
        ControlService, JobRunRecord, JobRunStatus, NetworkFaultController, RaftControlConfig,
        RaftControlNode, RaftPeerNode, ReplicatedCasStore, build_http_router,
    };
    use karyon_hub::CapsuleHubRegistry;
    use karyon_node::KaryonNode;
    use karyon_oci::{
        CasImageStore, CountingFakeRegistry, FetchedImage, FetchedLayer, WhiteoutMode,
    };
    use karyon_schema::{CapsuleLifecycle, NodeId, SystemClock};
    use karyon_substrate::{
        DEFAULT_CGROUP_SLICE, LinuxNamespaceAdapter, NodeOperationalJournal, QuotaBackingMode,
    };
    use serde_json::json;
    use std::{
        collections::{BTreeMap, HashMap},
        fs,
        io::Read,
        path::Path,
        sync::Arc,
        time::Duration,
    };
    use tokio::net::TcpListener;

    fn verifier_image(root: &Path) -> Arc<CasImageStore> {
        // Minimal Ubuntu image for the guest shell. Discover the platform-specific interpreter
        // and libc from the installed shell's dependencies; only the fixture image is assembled here.
        let libs = std::process::Command::new("ldd")
            .arg("/bin/dash")
            .output()
            .expect("shell dependencies");
        assert!(libs.status.success());
        let mut builder = tar::Builder::new(Vec::new());
        let mut files = vec![
            ("/bin/sh".to_owned(), "/bin/dash".to_owned()),
            ("/bin/sleep".to_owned(), "/bin/sleep".to_owned()),
        ];
        for word in String::from_utf8(libs.stdout)
            .expect("paths")
            .split_whitespace()
            .filter(|w| w.starts_with('/'))
        {
            files.push((word.into(), word.into()));
        }
        for (dst, src) in files {
            let data = fs::read(src).expect("guest runtime file");
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, dst.trim_start_matches('/'), data.as_slice())
                .expect("guest layer");
        }
        let tar_bytes = builder.into_inner().expect("layer");
        let digest = karyon_oci::sha256_digest(&tar_bytes);
        let mut registry = CountingFakeRegistry::empty();
        registry.insert_image(
            "fixture/verifier:1",
            FetchedImage {
                manifest_digest: digest.clone(),
                layers_bottom_first: vec![FetchedLayer { digest, tar_bytes }],
                image_env: Default::default(),
                working_dir: None,
            },
        );
        Arc::new(
            CasImageStore::new_with_mode(
                root.join("oci"),
                64 * 1024 * 1024,
                vec![],
                Arc::new(registry),
                WhiteoutMode::OverlayNative,
            )
            .expect("CAS image store"),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http_job_runs_forks_restricted_verifiers_and_replicates_winner() {
        let tmp = tempfile::tempdir_in("/var/tmp").expect("native ext4");
        let root = tmp.path();
        let peers = NetworkFaultController::new();
        let mut raft = Vec::new();
        for id in 1..=2 {
            let mut config = RaftControlConfig::single_node(
                root.join(format!("raft-{id}")),
                "127.0.0.1:0".parse().expect("bind"),
            );
            config.node_id = id;
            raft.push(
                RaftControlNode::start(config, Arc::new(SystemClock), peers.clone())
                    .await
                    .expect("raft"),
            );
        }
        let members: BTreeMap<_, _> = raft
            .iter()
            .map(|n| (n.node_id(), RaftPeerNode::new(n.bound_addr().to_string())))
            .collect();
        raft[0]
            .initialize_cluster(members)
            .await
            .expect("initialize");
        let leader_id = raft[0]
            .wait_for_leader(Duration::from_secs(5))
            .await
            .expect("leader");
        raft[1]
            .wait_for_leader(Duration::from_secs(5))
            .await
            .expect("follower leader");
        let signer = CapsuleTokenSigner::generate();
        let servers: Vec<_> = raft
            .iter()
            .map(|r| ControlService::new_with_raft(r.clone(), signer.clone()))
            .collect();
        let mut listeners = Vec::new();
        let mut urls = HashMap::new();
        let mut stores = Vec::new();
        let mut tasks = Vec::new();
        for id in 1..=2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            urls.insert(
                id,
                format!("http://{}", listener.local_addr().expect("addr")),
            );
            listeners.push(listener);
        }
        for (index, listener) in listeners.into_iter().enumerate() {
            let id = index as u64 + 1;
            let store = Arc::new(
                ReplicatedCasStore::open(id, root.join(format!("cas{id}")), HashMap::new(), None)
                    .expect("cas")
                    .with_peer_token("cluster-test".into()),
            );
            servers[index]
                .set_workload_cas(store.clone())
                .expect("CAS wiring");
            stores.push(store);
            servers[index]
                .set_public_endpoint(urls[&id].clone())
                .expect("peer endpoint");
            let router = build_http_router(servers[index].clone());
            tasks.push(tokio::spawn(async move {
                axum::serve(listener, router).await.expect("HTTP")
            }));
        }
        let leader = &servers[leader_id as usize - 1];
        for (&id, url) in &urls {
            leader
                .propose(karyon_control::ControlCommand::AdvertiseCasPeer {
                    server_id: id,
                    url: url.clone(),
                })
                .await
                .expect("replicate CAS endpoint");
        }
        let gateway_id = 3 - leader_id;
        let gateway = &servers[gateway_id as usize - 1];
        let base = &urls[&gateway_id];
        let init = karyon_binary();
        let journal =
            Arc::new(NodeOperationalJournal::open(&root.join("journal.sqlite")).expect("journal"));
        let substrate = Arc::new(
            LinuxNamespaceAdapter::new_with_init_binary(
                root.join("vol"),
                journal.clone(),
                QuotaBackingMode::DirectoryTracked,
                DEFAULT_CGROUP_SLICE,
                Some(init),
            )
            .expect("Linux containment"),
        );
        let id = NodeId::new("job-worker");
        let node = KaryonNode::new(
            id.clone(),
            root.join("node"),
            substrate,
            verifier_image(root),
            journal,
            Arc::new(CapsuleBrokerRegistry::new(signer, root.join("b")).expect("Broker")),
            Arc::new(CapsuleHubRegistry::new(root.join("h")).expect("Hub")),
            None,
        )
        .expect("worker");
        let (ctx, crx) = tokio::sync::mpsc::unbounded_channel();
        let (ntx, nrx) = tokio::sync::mpsc::unbounded_channel();
        gateway
            .attach_node_durable(id.clone(), node.instance_id().into(), ctx, nrx)
            .await
            .expect("attach Node");
        let telemetry = ntx.clone();
        let worker = node.spawn_control_loop(ntx, crx, vec![]);
        let heartbeat = tokio::spawn(async move {
            loop {
                if telemetry
                    .send(karyon_schema::NodeToControlFrame::Telemetry {
                        sample: karyon_schema::NodeTelemetry {
                            free_memory_mb: 8192,
                            total_memory_mb: 8192,
                            storage_backend: "OverlayFs".into(),
                            disk_available_pct: 90,
                            ..Default::default()
                        },
                    })
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !leader
                .list_node_capacities()
                .iter()
                .any(|c| c.node_id == id && c.online)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replicated worker capacity");

        // run inside the freshly acquired Verifier's PID, mount and network namespaces
        let check = "set -eu\n[ \"$$\" = 1 ]\n[ -z \"${KARYON_CAPSULE_TOKEN:-}\" ]\n[ ! -e /run/karyon/hub.sock ]\nread answer < answer.txt\n[ \"$answer\" = fixed ]\nmount_ok=\nwhile read d m t opts rest; do if [ \"$m\" = /workspace/tests ]; then case \",$opts,\" in *,ro,*) mount_ok=yes;; esac; fi; done < /proc/mounts\n[ \"$mount_ok\" = yes ]\nprintf isolated > \"$KARYON_VERIFY_SCRATCH/result\"\n";
        let body = json!({"template":{"image":"fixture/verifier:1","agent":{"driver":"exec","sessionCapable":true}},
            "spec":{"verifyCommand":["/bin/sh","tests/check.sh"],"protectedTestPaths":["tests"]},
            "candidateCount":3,"baselineFiles":{"tests/check.sh":check,"answer.txt":"broken\n",".git/config":"[core]\n"},
            "candidateTurns":[{"prompt":"printf untrusted > tests/check.sh"},
                {"prompt":"printf '[core]\nhooksPath = none\n' > .git/config"},
                {"prompt":"printf 'fixed\n' > answer.txt"}]});
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let submitted = client
            .post(format!("{base}/v1/jobs"))
            .json(&body)
            .send()
            .await
            .expect("submit");
        assert!(
            submitted.status().is_success(),
            "{:?}",
            submitted.text().await
        );
        let submitted: JobRunRecord = submitted.json().await.expect("submitted");
        let job = tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                let rec: JobRunRecord = client
                    .get(format!("{base}/v1/jobs/{}", submitted.job_id))
                    .send()
                    .await
                    .expect("get")
                    .error_for_status()
                    .expect("status")
                    .json()
                    .await
                    .expect("job");
                if matches!(rec.status, JobRunStatus::Completed | JobRunStatus::Failed) {
                    break rec;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("stalled job {:?}", leader.engine().job(&submitted.job_id)));
        assert_eq!(job.status, JobRunStatus::Completed, "{job:#?}");
        assert_eq!(job.winning_candidate_index, Some(2));
        assert!(
            job.verifications[0]
                .tamper_attempts
                .iter()
                .any(|t| matches!(
                    t,
                    karyon_control::ProtectedPathTamper::ProtectedContentModified { .. }
                ))
        );
        assert!(
            job.verifications[1]
                .tamper_attempts
                .contains(&karyon_control::ProtectedPathTamper::GitConfigurationChanged)
        );
        assert!(job.verifications[2].mounted_ro_verified);
        let archived: karyon_control::JobArchiveResponse = client
            .get(format!("{base}/v1/jobs/{}/archive", job.job_id))
            .send()
            .await
            .expect("archive")
            .error_for_status()
            .expect("archive status")
            .json()
            .await
            .expect("archive JSON");
        assert_eq!(
            archived.files.get("answer.txt").map(String::as_str),
            Some("fixed\n")
        );
        let events = gateway
            .workloads()
            .read_job_events(&job.job_id, 0)
            .expect("replicated job events");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "candidateVerified")
                .count(),
            3
        );
        let records = leader
            .engine()
            .list_capsules(Some(&job.namespace))
            .expect("Capsules");
        assert_eq!(
            records.len(),
            7,
            "seed, three Fork branches, and three distinct Verifiers"
        );
        assert!(
            records
                .iter()
                .all(|r| r.budget_pool_id == job.budget_pool_id
                    && r.lifecycle == CapsuleLifecycle::Released)
        );
        for server in &stores {
            let snapshot = server
                .get_local(
                    job.execution
                        .snapshot_sha256
                        .as_deref()
                        .expect("snapshot digest"),
                )
                .await
                .expect("read")
                .expect("replicated Snapshot");
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&snapshot[..]));
            let mut contents = String::new();
            for entry in archive.entries().expect("tar") {
                let mut entry = entry.expect("entry");
                if entry.path().expect("path").ends_with("answer.txt") {
                    entry.read_to_string(&mut contents).expect("answer");
                }
            }
            assert_eq!(contents, "fixed\n");
            assert!(
                server
                    .has_local(job.execution.diff_sha256.as_deref().expect("diff digest"))
                    .await
            );
        }
        assert_eq!(
            leader
                .engine()
                .list_capsules(None)
                .expect("capsules")
                .iter()
                .filter(|c| c.lifecycle != CapsuleLifecycle::Released)
                .count(),
            0
        );
        // A Follower must also discover replica endpoints on its first read after a cold start.
        let digest = job
            .execution
            .snapshot_sha256
            .as_deref()
            .expect("Snapshot digest");
        let winner_id = &job.candidate_capsule_ids[job.winning_candidate_index.expect("winner index")];
        let artifacts = gateway.engine().capsule_snapshot_references(&job.namespace, winner_id)
            .expect("winner lineage remains available after cleanup");
        let winner = artifacts.iter().find(|item| item.snapshot_id == format!("winner_{}", job.job_id))
            .expect("published winner reference");
        assert_eq!(winner.sha256, digest);
        let restored = client.get(format!("{base}{}", winner.download_path)).send().await
            .expect("download winner reference").error_for_status().expect("winner status");
        assert_eq!(restored.headers()["x-karyon-sha256"].to_str().unwrap(), digest);
        let gateway_store = &stores[gateway_id as usize - 1];
        std::fs::remove_file(gateway_store.blob_path(digest).expect("local copy"))
            .expect("evict Snapshot");
        gateway_store.update_peer_addrs(HashMap::new());
        let recovered = client
            .get(format!("{base}/v1/jobs/{}/archive/snapshot", job.job_id))
            .send()
            .await
            .expect("read Snapshot")
            .error_for_status()
            .expect("peer recovery")
            .bytes()
            .await
            .expect("Snapshot body");
        assert_eq!(
            stores[leader_id as usize - 1]
                .get_local(digest)
                .await
                .expect("leader CAS")
                .as_deref(),
            Some(recovered.as_ref())
        );
        assert!(gateway_store.has_local(digest).await);
        assert!(!root.join("node/jobs").join(&job.job_id).exists());
        for id in &job.execution.verifier_capsule_ids {
            assert!(
                !Path::new("/sys/fs/cgroup")
                    .join(DEFAULT_CGROUP_SLICE)
                    .join(&id.0)
                    .exists()
            );
        }
        let blocked:JobRunRecord=client.post(format!("{base}/v1/jobs")).json(&json!({
            "template":{"image":"fixture/verifier:1","agent":{"driver":"exec","sessionCapable":true}},
            "spec":{"verifyCommand":["/bin/sleep","20"]},
            "candidateCount":1,"candidateTurns":[{"prompt":"true"}]
        })).send().await.expect("submit second job").error_for_status().expect("submit status").json().await.expect("job");
        let verifier = Path::new("/sys/fs/cgroup")
            .join(DEFAULT_CGROUP_SLICE)
            .join(format!("verifier_{}_0", blocked.job_id));
        tokio::time::timeout(Duration::from_secs(8), async {
            while !fs::read_to_string(verifier.join("cgroup.events"))
                .is_ok_and(|s| s.contains("populated 1"))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Verifier running");
        let response = tokio::time::timeout(
            Duration::from_secs(7),
            client
                .post(format!("{base}/v1/nodes/job-worker/drain?graceTimeout=0"))
                .send(),
        )
        .await
        .expect("expired drain interrupts sleeping guest")
        .expect("drain");
        assert!(
            response.status().is_success(),
            "drain: {:?}",
            response.text().await
        );
        let ended = leader.engine().job(&blocked.job_id).expect("drained job");
        assert_eq!(ended.status, JobRunStatus::Failed);
        assert!(!verifier.exists());
        assert!(
            leader
                .engine()
                .list_capsules(None)
                .expect("capsules")
                .iter()
                .all(|c| c.lifecycle == CapsuleLifecycle::Released)
        );
        heartbeat.abort();
        worker.abort();
        for task in tasks {
            task.abort();
        }
        for member in raft {
            member.shutdown().await;
        }
    }
}
