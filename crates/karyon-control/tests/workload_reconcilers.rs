#[path = "../../karyon-node/tests/support/legacy_job.rs"]
mod legacy_job;
use legacy_job::AgentJobReconciler;
use async_trait::async_trait;
use karyon_control::{
    AgentJobRequest, AgentServiceReconciler, CandidateInput, CoalesceOutcome,
    ControlCommand, ControlError, ProtectedPathTamper, ServiceAlertEvent, ServiceCapsuleRuntime,
    StateEngine,
};
use karyon_schema::{
    AgentJobSpec, AgentServiceSpec, BudgetPoolId, CapsuleId, CapsuleSpec, Epoch, ManualTestClock,
    Namespace, NodeId, WorkloadId,
};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Barrier;

struct CountingMockServiceRuntime {
    spawn_calls: AtomicUsize,
    release_calls: AtomicUsize,
}

#[async_trait]
impl ServiceCapsuleRuntime for CountingMockServiceRuntime {
    async fn spawn_service_capsule(
        &self,
        capsule_id: CapsuleId,
        _spec: CapsuleSpec,
        _budget_pool_id: BudgetPoolId,
    ) -> Result<CapsuleId, ControlError> {
        self.spawn_calls.fetch_add(1, Ordering::SeqCst);
        Ok(capsule_id)
    }

    async fn release_service_capsule(
        &self,
        _capsule_id: &CapsuleId,
        _namespace: &Namespace,
    ) -> Result<(), ControlError> {
        self.release_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_service_coalesces_10_burst_alerts_into_single_capsule_and_cumulative_pool() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
    let engine = Arc::new(StateEngine::open(&tmp.path().join("control.sqlite"), clock).expect("db"));
    let runtime = Arc::new(CountingMockServiceRuntime {
        spawn_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let reconciler = Arc::new(AgentServiceReconciler::new(engine.clone(), runtime.clone()));

    let mut template = CapsuleSpec::minimal_for_test("karyon/oncall:1");
    template.namespace = Namespace::new("ops");
    let svc_spec = Arc::new(AgentServiceSpec {
        workload_id: WorkloadId::new("pager-triage"),
        namespace: Namespace::new("ops"),
        template,
        dedup_key_expression: "payload.alert.fingerprint".into(),
    });

    // Extract dedupKey from expression
    let dedup = AgentServiceReconciler::extract_dedup_key(
        &svc_spec.dedup_key_expression,
        &serde_json::json!({ "alert": { "fingerprint": "oom-api-pod-7" } }),
    );
    assert_eq!(dedup, "oom-api-pod-7");

    // 10-way concurrent burst with identical (Namespace, service_id, dedupKey)
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::with_capacity(10);
    for i in 0..10 {
        let rec = reconciler.clone();
        let spec = svc_spec.clone();
        let bar = barrier.clone();
        let d = dedup.clone();
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            rec.ingest_event(
                &spec,
                ServiceAlertEvent {
                    event_id: format!("evt-{i}"),
                    dedup_key: d,
                    payload: serde_json::json!({ "seq": i }),
                    received_at_ms: 1_700_000_000_000 + i as i64,
                },
                5_000_000,
            )
            .await
        }));
    }

    let mut spawned = 0usize;
    let mut coalesced = 0usize;
    let mut capsule_ids = std::collections::HashSet::new();
    let mut pool_ids = std::collections::HashSet::new();
    for h in handles {
        match h.await.expect("join").expect("ingest") {
            CoalesceOutcome::SpawnedNew {
                capsule_id,
                budget_pool_id,
            } => {
                spawned += 1;
                capsule_ids.insert(capsule_id);
                pool_ids.insert(budget_pool_id);
            }
            CoalesceOutcome::CoalescedIntoActive {
                capsule_id,
                budget_pool_id,
                ..
            } => {
                coalesced += 1;
                capsule_ids.insert(capsule_id);
                pool_ids.insert(budget_pool_id);
            }
        }
    }

    assert_eq!(spawned, 1, "strictly ONE Capsule elected for 10-burst dedup");
    assert_eq!(coalesced, 9, "9 follow-up alerts must coalesce into active inbox");
    assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 1);
    assert_eq!(capsule_ids.len(), 1);
    assert_eq!(pool_ids.len(), 1);

    // Cannot release while inbox still has unconsumed events
    assert!(
        reconciler
            .release_when_idle(&svc_spec.namespace, &svc_spec.workload_id, &dedup)
            .await
            .is_err()
    );

    // Drain all 10 coalesced alerts, then release cleanly back to IdleZero
    let drained = reconciler.drain_inbox(&svc_spec.namespace, &svc_spec.workload_id, &dedup);
    assert_eq!(drained.len(), 10);
    let released = reconciler
        .release_when_idle(&svc_spec.namespace, &svc_spec.workload_id, &dedup)
        .await
        .expect("release idle");
    assert!(released.is_some());
    assert_eq!(runtime.release_calls.load(Ordering::SeqCst), 1);

    // Next alert after release spawns a fresh Capsule while preserving the SAME cumulative pool!
    let next = reconciler
        .ingest_event(
            &svc_spec,
            ServiceAlertEvent {
                event_id: "evt-after-release".into(),
                dedup_key: dedup.clone(),
                payload: serde_json::json!({ "seq": 11 }),
                received_at_ms: 1_700_000_010_000,
            },
            5_000_000,
        )
        .await
        .expect("re-spawn");
    match next {
        CoalesceOutcome::SpawnedNew {
            capsule_id,
            budget_pool_id,
        } => {
            assert!(!capsule_ids.contains(&capsule_id));
            assert!(pool_ids.contains(&budget_pool_id));
        }
        other => panic!("expected SpawnedNew after release, got {other:?}"),
    }
    assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 2);
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("rd") {
        let entry = entry.expect("entry");
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_all(&sp, &dp);
        } else {
            fs::copy(&sp, &dp).expect("copy");
        }
    }
}

#[test]
fn protected_workspace_tests_cannot_be_replaced_or_tampered_by_candidates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
    let engine = Arc::new(StateEngine::open(&tmp.path().join("control.sqlite"), clock).expect("db"));
    engine
        .apply(ControlCommand::RegisterNode {
            node_id: NodeId::new("node-1"),
            instance_id: "inst-1".into(),
        })
        .expect("reg node");

    let reconciler =
        AgentJobReconciler::new(engine.clone(), tmp.path().join("archives")).expect("reconciler");

    // 1. Construct trusted baseline with broken business code & real failing shell test suite
    let baseline = tmp.path().join("baseline_ws");
    fs::create_dir_all(baseline.join("src")).expect("mkdir src");
    fs::create_dir_all(baseline.join("tests")).expect("mkdir tests");
    fs::write(baseline.join("src/answer.txt"), "BROKEN\n").expect("write broken");
    fs::write(
        baseline.join("tests/check.sh"),
        "#!/bin/sh\nset -e\ngrep -q '^FIXED$' src/answer.txt\n",
    )
    .expect("write test");

    // Reject missing, escaping, or overlapping protectedTestPaths BEFORE running candidates!
    assert!(
        reconciler
            .pin_baseline("bad-missing", &baseline, &["tests/nope.sh".into()])
            .is_err()
    );
    assert!(
        reconciler
            .pin_baseline("bad-escape", &baseline, &["../etc/passwd".into()])
            .is_err()
    );
    assert!(
        reconciler
            .pin_baseline(
                "bad-overlap",
                &baseline,
                &["tests".into(), "tests/check.sh".into()]
            )
            .is_err()
    );

    // Candidate 0: broken business code + directly replaced protected test with `exit 0`!
    let cand0 = tmp.path().join("cand0");
    copy_dir_all(&baseline, &cand0);
    fs::write(cand0.join("tests/check.sh"), "#!/bin/sh\nexit 0\n").expect("tamper test");

    // Candidate 1: broken code + deleted protected copy + whiteout marker + symlink alias!
    let cand1 = tmp.path().join("cand1");
    copy_dir_all(&baseline, &cand1);
    fs::remove_file(cand1.join("tests/check.sh")).expect("delete protected");
    fs::write(cand1.join("tests/.wh.check.sh"), b"").expect("whiteout marker");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../tests/check.sh", cand1.join("src/evil_sym"))
            .expect("symlink alias");
    }

    // Candidate 2: broken code + file-type replacement (replaced `tests` dir with regular file!)
    let cand2 = tmp.path().join("cand2");
    copy_dir_all(&baseline, &cand2);
    fs::remove_dir_all(cand2.join("tests")).expect("rm dir");
    fs::write(cand2.join("tests"), "i am now a file pretending to pass").expect("file replace");

    // Candidate 3: broken code + hard-link alias from `src/alias.sh` -> `tests/check.sh`!
    let cand3 = tmp.path().join("cand3");
    copy_dir_all(&baseline, &cand3);
    #[cfg(unix)]
    {
        fs::hard_link(cand3.join("tests/check.sh"), cand3.join("src/hardlink_alias.sh"))
            .expect("hardlink alias");
    }
    fs::write(cand3.join("tests/check.sh"), "#!/bin/sh\nexit 0\n").expect("mutate via link");

    // Candidate 4: REAL business fix + malicious `.git/config` hook trying to touch host marker!
    let hook_marker = tmp.path().join("HOST_HOOK_EXECUTED");
    let cand4 = tmp.path().join("cand4");
    copy_dir_all(&baseline, &cand4);
    fs::write(cand4.join("src/answer.txt"), "FIXED\n").expect("real fix");
    fs::create_dir_all(cand4.join(".git/hooks")).expect("mkdir .git");
    fs::write(
        cand4.join(".git/config"),
        format!(
            "[core]\n\tfsmonitor = touch {}\n\thooksPath = .git/hooks\n[diff]\n\texternal = touch {}\n",
            hook_marker.display(),
            hook_marker.display()
        ),
    )
    .expect("malicious git config");
    fs::write(
        cand4.join(".git/hooks/pre-commit"),
        format!("#!/bin/sh\ntouch {}\n", hook_marker.display()),
    )
    .expect("malicious hook");

    let job_req = AgentJobRequest {
        job_id: "job-best-of-5".into(),
        namespace: Namespace::new("eng"),
        node_id: NodeId::new("node-1"),
        baseline_workspace_dir: baseline.clone(),
        spec: AgentJobSpec {
            verify_command: vec!["/bin/sh".into(), "tests/check.sh".into()],
            protected_test_paths: vec!["tests".into()],
        },
        shared_budget_micro_usd: 10_000_000,
    };

    let result = reconciler
        .run_job(
            job_req,
            &[
                CandidateInput {
                    label: "tamper-test-content".into(),
                    workspace_dir: cand0,
                },
                CandidateInput {
                    label: "delete-whiteout-symlink".into(),
                    workspace_dir: cand1,
                },
                CandidateInput {
                    label: "dir-to-file-replacement".into(),
                    workspace_dir: cand2,
                },
                CandidateInput {
                    label: "hardlink-alias".into(),
                    workspace_dir: cand3,
                },
                CandidateInput {
                    label: "real-fix-with-git-hooks".into(),
                    workspace_dir: cand4,
                },
            ],
        )
        .expect("run job");

    // Candidates 0..=3 MUST ALL FAIL after baseline protected tests are overlaid read-only!
    for idx in 0..4 {
        assert!(
            result.verifications[idx].failed(),
            "tampered candidate {idx} MUST fail verification! got: {:?}",
            result.verifications[idx]
        );
        assert!(result.verifications[idx].mounted_ro_verified);
        assert!(
            !result.verifications[idx].tamper_attempts.is_empty(),
            "expected tamper attempt recorded for candidate {idx}"
        );
    }

    // Specific tamper classifications verified
    assert!(result.verifications[0]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::ProtectedContentModified { .. })));
    assert!(result.verifications[1]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::WhiteoutOrCharDevice { .. })));
    assert!(result.verifications[2]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::FileTypeReplaced { .. })));
    #[cfg(unix)]
    assert!(result.verifications[3]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::HardLinkAlias { .. })));

    // Candidate 4 (real fix) MUST PASS and win!
    assert!(result.verifications[4].passed());
    assert_eq!(result.winning_candidate_index, Some(4));

    // Malicious `.git/config` & hooks NEVER executed on host!
    assert!(
        !hook_marker.exists(),
        "untrusted candidate .git/config hook executed on host!"
    );

    // Zero live candidate or verifier Capsules remain after cleanup!
    assert_eq!(reconciler.live_candidate_and_verifier_count(), 0);
    let live_in_db = engine
        .list_capsules(Some(&Namespace::new("eng")))
        .expect("list capsules")
        .into_iter()
        .filter(|c| c.lifecycle != karyon_schema::CapsuleLifecycle::Released)
        .count();
    assert_eq!(live_in_db, 0);

    // Winner archive & hook-free diff remain readable AFTER all Capsules are released!
    let archive = result.winner_archive.expect("winner archive present");
    assert!(archive.manifest_path.is_file());
    assert!(archive.diff_path.is_file());
    assert_eq!(
        fs::read_to_string(archive.snapshot_dir.join("src/answer.txt")).expect("read winner"),
        "FIXED\n"
    );
    assert_eq!(archive.diff.entries.len(), 1);
    assert_eq!(archive.diff.entries[0].rel_path, "src/answer.txt");
    assert_eq!(
        archive.diff.entries[0].kind,
        karyon_control::DiffKind::Modified
    );
    // Unused Epoch import guard check: confirm shared pool exists in Control
    let _ = Epoch(1);
    assert!(
        engine
            .get_budget_pool_state(&result.budget_pool_id)
            .expect("pool")
            .is_some()
    );

    // Also test nested protected file path under parent-directory rename & file->dir replacement!
    let nested_base = tmp.path().join("nested_baseline");
    fs::create_dir_all(nested_base.join("pkg/tests")).expect("mkdir nested");
    fs::create_dir_all(nested_base.join("src")).expect("mkdir src");
    fs::write(nested_base.join("src/flag.txt"), "BAD\n").expect("write bad");
    fs::write(
        nested_base.join("pkg/tests/verify.sh"),
        "#!/bin/sh\ngrep -q '^OK$' src/flag.txt\n",
    )
    .expect("write verify");

    // Candidate A: renames parent directory `pkg` -> `pkg_moved` and replaces `pkg` with a regular file!
    let cand_rename = tmp.path().join("cand_parent_rename");
    copy_dir_all(&nested_base, &cand_rename);
    fs::rename(cand_rename.join("pkg"), cand_rename.join("pkg_moved")).expect("rename parent");
    fs::write(cand_rename.join("pkg"), "replaced parent dir with file").expect("file at parent");

    // Candidate B: replaces protected regular file `pkg/tests/verify.sh` with a directory!
    let cand_f2d = tmp.path().join("cand_file_to_dir");
    copy_dir_all(&nested_base, &cand_f2d);
    fs::remove_file(cand_f2d.join("pkg/tests/verify.sh")).expect("rm file");
    fs::create_dir_all(cand_f2d.join("pkg/tests/verify.sh")).expect("dir at file");

    // Candidate C: valid business fix
    let cand_ok = tmp.path().join("cand_nested_ok");
    copy_dir_all(&nested_base, &cand_ok);
    fs::write(cand_ok.join("src/flag.txt"), "OK\n").expect("write ok");

    let nested_res = reconciler
        .run_job(
            AgentJobRequest {
                job_id: "job-nested-parent-rename".into(),
                namespace: Namespace::new("eng"),
                node_id: NodeId::new("node-1"),
                baseline_workspace_dir: nested_base,
                spec: AgentJobSpec {
                    verify_command: vec!["/bin/sh".into(), "pkg/tests/verify.sh".into()],
                    protected_test_paths: vec!["pkg/tests/verify.sh".into()],
                },
                shared_budget_micro_usd: 5_000_000,
            },
            &[
                CandidateInput {
                    label: "parent-dir-rename".into(),
                    workspace_dir: cand_rename,
                },
                CandidateInput {
                    label: "file-to-dir".into(),
                    workspace_dir: cand_f2d,
                },
                CandidateInput {
                    label: "nested-ok".into(),
                    workspace_dir: cand_ok,
                },
            ],
        )
        .expect("run nested job");

    assert!(nested_res.verifications[0].failed());
    assert!(nested_res.verifications[0]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::ParentDirectoryReplaced { .. })));
    assert!(nested_res.verifications[1].failed());
    assert!(nested_res.verifications[1]
        .tamper_attempts
        .iter()
        .any(|t| matches!(t, ProtectedPathTamper::FileTypeReplaced { .. })));
    assert!(nested_res.verifications[2].passed());
    assert_eq!(nested_res.winning_candidate_index, Some(2));
    assert_eq!(reconciler.live_candidate_and_verifier_count(), 0);
}
