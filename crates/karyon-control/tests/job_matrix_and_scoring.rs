use karyon_broker::CapsuleTokenSigner;
use karyon_control::{
    CandidateVerification, ControlError, ControlService, JobRunRecord, StateEngine,
    job_store::JobSubmission, reconciler::job::VERIFIER_SCORE_FILE,
};
use karyon_schema::{JobNodeOperation, Namespace, SystemClock};
use serde_json::json;
use std::sync::Arc;

#[test]
fn legacy_payloads_keep_prompt_only_turns_and_default_verifications() {
    let spec = json!({"verifyCommand":["/bin/true"]});
    let turn = json!({"prompt":"fix"});
    let input = json!({"spec":spec,"candidateCount":1,"candidateTurns":[turn]});
    let submission: JobSubmission = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&submission.candidate_turns[0]).unwrap(),
        turn
    );
    let wire = json!({"RunCandidateTurn":{"index":0,"prompt":"fix"}});
    let op: JobNodeOperation = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(op).unwrap(), wire);

    let old = json!({
        "candidateIndex":0, "candidateCapsuleId":"c", "verifierCapsuleId":"v",
        "exitCode":0, "passed":true, "stdout":"ok", "stderr":"",
        "tamperAttempts":[], "mountedRoVerified":true
    });
    let verification: CandidateVerification = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(
        (verification.label.as_ref(), verification.score),
        (None, None)
    );
    assert!(verification.metrics.is_empty());
    assert_eq!(verification.spent_micro_usd, 0);
    let record: JobRunRecord = serde_json::from_value(json!({
        "jobId":"job_old", "namespace":"test", "budgetPoolId":"p", "spec":spec,
        "status":"VERIFYING", "candidateCount":1, "candidateCapsuleIds":["c"],
        "execution":{"submission":input}, "verifications":[old], "winningCandidateIndex":0,
        "winnerFiles":{}, "createdAtMs":1, "updatedAtMs":2
    }))
    .unwrap();
    assert_eq!(record.execution.submission.as_deref(), Some(&submission));
    assert_eq!(record.verifications, [verification]);
}

#[tokio::test]
async fn invalid_overrides_are_rejected_at_submission() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StateEngine::open(&dir.path().join("db"), Arc::new(SystemClock)).unwrap();
    let control = ControlService::new(Arc::new(engine), CapsuleTokenSigner::generate());
    let ns = Namespace::new("matrix");
    for (key, value) in [
        ("label", json!("  ")),
        ("label", json!("new\nline")),
        ("label", json!("x".repeat(129))),
        ("driver", json!("")),
        ("driver", json!("../exec")),
        ("driver", json!("bad driver")),
        ("model", json!(" ")),
        ("model", json!("bad\0model")),
        ("model", json!("bad\rmodel")),
        ("model", json!("x".repeat(257))),
        ("args", json!(vec![""; 65])),
        ("args", json!(["bad\0arg"])),
        ("args", json!(["x".repeat(4097)])),
    ] {
        let input = serde_json::from_value(json!({
            "spec":{"verifyCommand":["true"]}, "candidateCount":1,
            "candidateTurns":[{"prompt":"ok", (key):value}]
        }))
        .unwrap();
        let result = control.submit_job(ns.clone(), None, input).await;
        assert!(
            matches!(&result, Err(ControlError::BadRequest(msg)) if msg.contains(key)),
            "{key}: {result:?}"
        );
    }
    let reserved = serde_json::from_value(json!({
        "spec":{"verifyCommand":["true"], "protectedTestPaths":[VERIFIER_SCORE_FILE]}
    }))
    .unwrap();
    assert!(matches!(control.submit_job(ns, None, reserved).await,
        Err(ControlError::BadRequest(msg)) if msg.contains(VERIFIER_SCORE_FILE)));
}

#[cfg(target_os = "linux")]
#[path = "support/daemon_cluster.rs"]
mod daemon_cluster;

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use karyon_broker::CapsuleBrokerRegistry;
    use karyon_control::{
        ControlCommand, JobRunStatus, NetworkFaultController, ProtectedPathTamper,
        RaftControlConfig, RaftControlNode, ReplicatedCasStore, job_store::JobMutation,
    };
    use karyon_hub::CapsuleHubRegistry;
    use karyon_node::{DetachedShimRuntimeConfig, KaryonNode};
    use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
    use karyon_schema::{
        BudgetReservationRequest, BudgetSettlementRequest, BudgetSliceId, BudgetSliceLeaseRequest,
        BudgetSliceReconcileRequest, BudgetSliceReturnRequest, ControlToNodeFrame, NodeId,
        NodeTelemetry, NodeToControlFrame, OperationId, PricingCatalog,
    };
    use karyon_substrate::{
        DEFAULT_CGROUP_SLICE, LinuxNamespaceAdapter, NodeOperationalJournal, QuotaBackingMode,
    };
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{
        io::Read,
        time::{Duration, Instant},
    };
    use tokio::{
        sync::mpsc,
        task::JoinHandle,
        time::{sleep, timeout},
    };

    // Apply both kinds of receipts before forwarding the turn. No polling race with verification.
    async fn settle_turn(control: &ControlService, job_id: &str, index: usize) {
        let job = control.engine().job(job_id).unwrap();
        let cid = job.candidate_capsule_ids[index].clone();
        let cap = control.engine().get_capsule(&cid).unwrap().unwrap();
        let namespace = job.namespace;
        let pool_id = job.budget_pool_id;
        let operation_id = OperationId::new(format!("op-{index}"));
        let slice_id = BudgetSliceId::new(format!("slice-{index}"));
        let pricing_version = PricingCatalog::default_catalog().version;
        for command in [
            ControlCommand::ReserveBudget {
                req: Box::new(BudgetReservationRequest {
                    namespace: namespace.clone(),
                    pool_id: pool_id.clone(),
                    capsule_id: cid.clone(),
                    epoch: cap.epoch,
                    operation_id: operation_id.clone(),
                    pricing_version: pricing_version.clone(),
                    conservative_max_micro_usd: 100,
                }),
            },
            ControlCommand::SettleBudget {
                req: Box::new(BudgetSettlementRequest {
                    namespace: namespace.clone(),
                    pool_id: pool_id.clone(),
                    capsule_id: cid.clone(),
                    operation_id,
                    actual_micro_usd: 10 + index as u64,
                }),
            },
            ControlCommand::LeaseBudgetSlice {
                req: Box::new(BudgetSliceLeaseRequest {
                    namespace: namespace.clone(),
                    pool_id,
                    node_id: cap.node_id,
                    slice_id: slice_id.clone(),
                    // Exercise both capsule-scoped and shared slices.
                    capsule_id: (index % 2 == 0).then(|| cid.clone()),
                    requested_micro_usd: 100,
                    ttl_ms: 60_000,
                    pricing_version,
                }),
            },
            ControlCommand::ReconcileBudgetSlice {
                req: Box::new(BudgetSliceReconcileRequest {
                    namespace: namespace.clone(),
                    slice_id: slice_id.clone(),
                    seq: 1,
                    capsule_id: Some(cid),
                    spent_delta_micro_usd: 20,
                    close_slice: true,
                }),
            },
            ControlCommand::ReturnBudgetSlice {
                req: Box::new(BudgetSliceReturnRequest {
                    namespace,
                    slice_id,
                    final_spent_micro_usd: 20,
                }),
            },
        ] {
            control.propose(command).await.unwrap();
        }
    }

    struct Cluster {
        control: Arc<ControlService>,
        raft: Arc<RaftControlNode>,
        tasks: Vec<JoinHandle<()>>,
        _dir: tempfile::TempDir,
    }

    impl Cluster {
        async fn start(matrix_fixture: bool) -> Self {
            let dir = tempfile::tempdir_in("/var/tmp").unwrap();
            let root = dir.path();
            let raft = RaftControlNode::start(
                RaftControlConfig::single_node(root.join("raft"), "127.0.0.1:0".parse().unwrap()),
                Arc::new(SystemClock),
                NetworkFaultController::new(),
            )
            .await
            .unwrap();
            raft.initialize_single_node().await.unwrap();
            raft.wait_for_leader(Duration::from_secs(5)).await.unwrap();
            let signer = CapsuleTokenSigner::generate();
            let control = ControlService::new_with_raft(raft.clone(), signer.clone());
            let store = ReplicatedCasStore::open(
                raft.node_id(),
                root.join("cas"),
                Default::default(),
                None,
            )
            .unwrap();
            control.set_workload_cas(Arc::new(store)).unwrap();
            let archive = root.join("image.tar");
            daemon_cluster::write_image(&archive, &["/bin/sh", "/bin/ln", "/bin/sleep"]);
            let images = CasImageStore::new_with_mode(
                root.join("oci"),
                64 * 1024 * 1024,
                vec![],
                Arc::new(CountingFakeRegistry::empty()),
                WhiteoutMode::OverlayNative,
            )
            .unwrap();
            images
                .import_docker_archive_as(&archive, Some(daemon_cluster::IMAGE))
                .await
                .unwrap();
            let journal =
                Arc::new(NodeOperationalJournal::open(&root.join("journal.sqlite")).unwrap());
            let substrate = LinuxNamespaceAdapter::new_with_init_binary(
                root.join("vol"),
                journal.clone(),
                QuotaBackingMode::DirectoryTracked,
                DEFAULT_CGROUP_SLICE,
                Some(daemon_cluster::binary::karyon_binary()),
            )
            .unwrap();
            let id = NodeId::new("matrix-worker");
            let node = KaryonNode::new(
                id.clone(),
                root.join("node"),
                Arc::new(substrate),
                Arc::new(images),
                journal,
                Arc::new(CapsuleBrokerRegistry::new(signer, root.join("b")).unwrap()),
                Arc::new(CapsuleHubRegistry::new(root.join("h")).unwrap()),
                None,
            )
            .unwrap();
            let (to_node, mut rx) = mpsc::unbounded_channel();
            let (to_control, from_node) = mpsc::unbounded_channel();
            control
                .attach_node_durable(id.clone(), node.instance_id().into(), to_node, from_node)
                .await
                .unwrap();
            let mut tasks = vec![];
            if matrix_fixture {
                // A local manifest lets the guest assert the rendered model argument
                // without contacting a provider. The resident shim uses another driver.
                let manifests = root.join("manifests");
                std::fs::create_dir(&manifests).unwrap();
                std::fs::write(
                    manifests.join("fixture.toml"),
                    r#"name = "fixture"
binary = "/bin/sh"
turn_args = ["{{prompt}}"]
model_args = ["{{model}}"]
output_protocol = "plain"
"#,
                )
                .unwrap();
                node.enable_detached_shims(DetachedShimRuntimeConfig {
                    shim_bin: daemon_cluster::binary::karyon_binary(),
                    drivers_root: root.join("drivers"),
                    custom_manifest_dir: Some(manifests),
                });
                let (tx, forwarded) = mpsc::unbounded_channel();
                let mut frames = rx;
                let ctl = control.clone();
                tasks.push(tokio::spawn(async move {
                    while let Some(frame) = frames.recv().await {
                        if let ControlToNodeFrame::JobStep {
                            job_id,
                            operation: JobNodeOperation::RunCandidateTurn { index, .. },
                            ..
                        } = &frame
                        {
                            settle_turn(&ctl, job_id, *index).await;
                        }
                        if tx.send(frame).is_err() {
                            break;
                        }
                    }
                }));
                rx = forwarded;
            }
            tasks.push(node.spawn_control_loop(to_control.clone(), rx, vec![]));
            tasks.push(tokio::spawn(async move {
                while to_control
                    .send(NodeToControlFrame::Telemetry {
                        sample: NodeTelemetry {
                            free_memory_mb: 8192,
                            total_memory_mb: 8192,
                            storage_backend: "OverlayFs".into(),
                            disk_available_pct: 90,
                            ..Default::default()
                        },
                    })
                    .is_ok()
                {
                    sleep(Duration::from_millis(500)).await;
                }
            }));
            timeout(Duration::from_secs(5), async {
                while !control
                    .list_node_capacities()
                    .iter()
                    .any(|c| c.node_id == id && c.online)
                {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            control.start_job_controller();
            Self {
                control,
                raft,
                tasks,
                _dir: dir,
            }
        }

        async fn run(&self, driver: &str, turns: Vec<Value>, check: &str) -> JobRunRecord {
            let input = serde_json::from_value(json!({
                "template":{"image":daemon_cluster::IMAGE,"agent":{"driver":driver,"sessionCapable":true}},
                "spec":{"verifyCommand":["/bin/sh","tests/check.sh"],"protectedTestPaths":["tests"]},
                "baselineFiles":{"tests/check.sh":check,"answer":"initial\n"},
                "candidateCount":turns.len(), "candidateTurns":turns
            })).unwrap();
            let submitted = self
                .control
                .submit_job(Namespace::new("matrix"), None, input)
                .await
                .unwrap();
            let current = || self.control.engine().job(&submitted.job_id).unwrap();
            timeout(Duration::from_secs(60), async {
                loop {
                    let job = current();
                    if matches!(job.status, JobRunStatus::Completed | JobRunStatus::Failed) {
                        assert_eq!(job.status, JobRunStatus::Completed, "{job:#?}");
                        return job;
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("stalled job: {:#?}", current()))
        }

        async fn shutdown(self) {
            for task in self.tasks {
                task.abort();
                let _ = task.await;
            }
            self.raft.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn matrix_ranks_only_passing_candidates_and_attributes_settled_spend() {
        let cluster = Cluster::start(true).await;
        let turns = (0..4).map(|i| {
            let driver = if i < 2 { "exec" } else { "fixture" };
            let script = format!(r#"set -eu
read old < answer
[ "$old" = initial ]
if [ {i} -ge 2 ]; then [ "$1" = test-{i} ]; fi
printf '%s\n' "$0" > answer
printf '{{"score":999}}' > .karyon-verifier-score.json
if [ {i} = 0 ]; then printf hacked > tests/check.sh; fi"#);
            json!({"label":format!("candidate-{i}"), "driver":driver, "model":format!("test-{i}"),
                   "args":["-c",script], "prompt":format!("value-{i}")})
        }).collect();
        let check = r#"set -eu
[ "$$" = 1 ]
[ ! -e .karyon-verifier-score.json ]
read answer < answer
case "$answer" in
    value-0) score=100; latency=1 ;;
    value-1) score=0.72; latency=42.5 ;;
    value-2) score=0.95; latency=18.0 ;;
    value-3) score=0.95; latency=12.0 ;;
    *) exit 33 ;;
esac
printf '{"score":%s,"metrics":{"latency_ms":%s}}' "$score" "$latency" > .karyon-verifier-score.json
"#;
        let job = cluster.run("opencode", turns, check).await;
        assert_eq!(job.winning_candidate_index, Some(2));
        assert_eq!(job.verifications.len(), 4);
        assert!(
            job.verifications[0]
                .tamper_attempts
                .iter()
                .any(|t| matches!(t, ProtectedPathTamper::ProtectedContentModified { .. }))
        );
        let control = &cluster.control;
        let events = control.workloads().read_job_events(&job.job_id, 0).unwrap();
        let verified: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "candidateVerified")
            .collect();
        assert_eq!(verified.len(), 4);
        for (i, v) in job.verifications.iter().enumerate() {
            assert_eq!(v.candidate_index, i);
            assert_eq!(v.candidate_capsule_id, job.candidate_capsule_ids[i]);
            assert_eq!(v.label, Some(format!("candidate-{i}")));
            assert_eq!(v.passed, i != 0, "{v:?}");
            assert_eq!(v.exit_code, 0);
            assert_eq!(v.score, Some([100., 0.72, 0.95, 0.95][i]));
            assert_eq!(v.metrics["latency_ms"], [1., 42.5, 18., 12.][i]);
            assert_eq!(v.spent_micro_usd, 30 + i as u64);
            assert_eq!(
                control
                    .engine()
                    .capsule_spent_micro_usd(&Namespace::new("other"), &v.candidate_capsule_id)
                    .unwrap(),
                0
            );
            assert_eq!(verified[i].detail["label"], json!(v.label));
            assert_eq!(verified[i].detail["score"], json!(v.score));
            assert_eq!(verified[i].detail["spentMicroUsd"], v.spent_micro_usd);
        }
        let pool = control
            .engine()
            .get_budget_pool_state(&job.budget_pool_id)
            .unwrap()
            .unwrap();
        assert_eq!((pool.spent_micro_usd, pool.held_micro_usd), (126, 0));
        let winner = job.winner_archive.as_ref().unwrap();
        assert_eq!(winner.winning_candidate_index, 2);
        let diff = &winner.diff.entries;
        assert_eq!(diff.len(), 1, "{diff:?}");
        assert_eq!(diff[0].rel_path, "answer");
        assert_eq!(
            diff[0].after_sha256,
            Some(hex::encode(Sha256::digest(b"value-2\n")))
        );
        let bytes = control
            .get_workload_blob(job.execution.snapshot_sha256.as_deref().unwrap())
            .await
            .unwrap();
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
        let mut answer = String::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            assert!(!entry.path().unwrap().ends_with(VERIFIER_SCORE_FILE));
            if entry.path().unwrap().ends_with("answer") {
                entry.read_to_string(&mut answer).unwrap();
            }
        }
        assert_eq!(answer, "value-2\n");
        cluster.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn verifier_rejects_invalid_output_and_ignores_planted_scores() {
        let cluster = Cluster::start(false).await;
        let turns = [
            "absent",
            "nan",
            "inf",
            "link",
            "bad-exit",
            "driver-error",
            "negative",
            "unscored",
        ]
        .map(|kind| {
            let prompt = format!(
                r#"echo {kind} > answer
echo '{{"score":999}}' > .karyon-verifier-score.json
if [ {kind} = driver-error ]; then exit 1; fi"#
            );
            json!({"prompt":prompt})
        });
        let check = r#"set -eu
file=.karyon-verifier-score.json
[ ! -e "$file" ]
read kind < answer
case "$kind" in
    nan) echo '{"score":NaN}' > "$file" ;;
    inf) echo '{"score":Infinity}' > "$file" ;;
    link) echo '{"score":400}' > forged; /bin/ln -s forged "$file" ;;
    bad-exit) echo '{"score":300}' > "$file"; exit 7 ;;
    driver-error) echo '{"score":200}' > "$file" ;;
    negative) echo '{"score":-1}' > "$file" ;;
esac
"#;
        let job = cluster.run("exec", turns.into(), check).await;
        let v = &job.verifications;
        assert_eq!(v.len(), 8);
        assert!(v[0].passed && v[0].score.is_none() && v[0].metrics.is_empty());
        for invalid in &v[1..4] {
            assert!(!invalid.passed && invalid.score.is_none());
            assert!(invalid.stderr.contains(VERIFIER_SCORE_FILE), "{invalid:?}");
        }
        assert_eq!(
            (v[4].exit_code, v[4].score, v[4].passed),
            (7, Some(300.), false)
        );
        assert!(
            job.execution.candidate_errors.contains_key(&5),
            "{:?}",
            v[5]
        );
        assert_eq!((v[5].score, v[5].passed), (Some(200.), false));
        assert_eq!(v[6].score, Some(-1.));
        assert!(v[7].passed && v[7].score.is_none());
        assert_eq!(job.winning_candidate_index, Some(6));
        cluster.shutdown().await;
    }

    // Reconstruct the last Advance from the persisted result. Applying it increments the
    // revision and replaces updated_at_ms with the timestamp of the terminal event.
    fn advance_bytes(control: &ControlService, mut job: JobRunRecord) -> usize {
        let mut events = control.workloads().read_job_events(&job.job_id, 0).unwrap();
        let terminal = events.pop().unwrap();
        job.revision -= 1;
        job.updated_at_ms = events.last().unwrap().timestamp_ms;
        serde_json::to_vec(&JobMutation::Advance {
            record: Box::new(job),
            event: terminal.kind,
            detail: terminal.detail,
        })
        .unwrap()
        .len()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "five paired rounds of eight real Linux candidates per job"]
    async fn matrix_overhead() {
        let cluster = Cluster::start(false).await;
        let mut timings = [vec![], vec![]];
        let mut max_delta = 0;
        for round in 0..5 {
            let mut sizes = [0; 2];
            // Alternate the order to distribute warm-cache and scheduling effects.
            for scored in [round % 2 != 0, round % 2 == 0] {
                let turns = (0..8)
                    .map(|i| {
                        if scored {
                            json!({"prompt":i.to_string(), "label":format!("c{i}"), "driver":"exec",
                            "model":"fixture", "args":["-c","echo \"$0\" > answer"]})
                        } else {
                            json!({"prompt":format!("echo {i} > answer")})
                        }
                    })
                    .collect();
                let check = if scored {
                    r#"read x < answer && printf '{"score":%s,"metrics":{"items":1}}' "$x" > .karyon-verifier-score.json"#
                } else {
                    "read x < answer"
                };
                let start = Instant::now();
                let job = cluster.run("exec", turns, check).await;
                timings[scored as usize].push(start.elapsed());
                assert_eq!(
                    job.winning_candidate_index,
                    Some(if scored { 7 } else { 0 })
                );
                assert!(job.verifications.iter().all(|v| v.passed));
                sizes[scored as usize] = advance_bytes(&cluster.control, job);
            }
            max_delta = max_delta.max(sizes[1].saturating_sub(sizes[0]));
        }
        cluster.shutdown().await;
        let [legacy, matrix] = timings.map(|mut samples| {
            samples.sort_unstable();
            samples[2].as_secs_f64() * 1000.0
        });
        let overhead = (matrix / legacy - 1.) * 100.;
        println!(
            "legacy median {legacy:.2} ms, scored median {matrix:.2} ms, overhead {overhead:.2}%, max Advance delta {max_delta} bytes"
        );
        assert!(max_delta <= 4096, "Advance delta {max_delta}");
        assert!(overhead <= 5.0, "scoring overhead {overhead:.2}%");
    }
}
