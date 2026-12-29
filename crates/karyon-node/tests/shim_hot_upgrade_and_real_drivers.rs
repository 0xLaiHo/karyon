//! Ticket 06 end-to-end verification:
//! 1. Detached `setsid` `karyon internal-shim` (`oom_score_adj = -999`, mmap `events.ring`,
//!    framed MessagePack RPC over `shim.sock`, PTY master) surviving real `SIGKILL` of
//!    `karyon-node` mid-turn with `0` lost events and live PTY re-attach.
//! 2. Crash-persistent `MAP_SHARED` `EventRingBuffer` reload & explicit `EvictionGap`.
//! 3. Real subprocess execution & graded session `Fork` isolation across `native_fork`
//!    (`claude-code`), `local_rekey` (`opencode`), `transcript_handoff` (`codex`), BYO custom
//!    `.toml` manifest, and `exec` sessionless driver.
//! 4. `StallDetector` halting a 4x repeating tool-error real subprocess early and emitting
//!    `KaryonAgentEvent::StallDetected`.

#[cfg(unix)]
mod unix_suite {
    use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
    use karyon_drivers::{
        AgentDriver, BranchContext, DriverBootstrapCtx, DriverManager, ForkStrategy,
        StallDetector,
    };
    use karyon_hub::CapsuleHubRegistry;
    use karyon_node::{
        DetachedShimClient, EventRingBuffer, KaryonNode, ShimBootstrapConfig,
        run_internal_shim_daemon_with_config,
    };
    use karyon_oci::{CasImageStore, HttpRegistryFetcher};
    use karyon_schema::{
        CapsuleId, CapsuleLifecycle, Epoch, KaryonAgentEvent, KaryonEventPayload, Namespace, NodeId,
    };
    use karyon_substrate::{
        BranchStorageInfo, FakeMemorySubstrate, JournalCapsuleRecord, NodeOperationalJournal,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[derive(Serialize, Deserialize)]
    struct NodeV1ReadyMarker {
        node_v1_pid: u32,
        shim_pid: u32,
        shim_instance_id: String,
        sock_path: PathBuf,
        events_before_ready: u64,
    }

    pub fn maybe_dispatch_helper_mode() -> Option<i32> {
        let args: Vec<String> = std::env::args().collect();
        if args.len() >= 2 && args[1] == "internal-shim" {
            let mut capsule = String::new();
            let mut epoch = 1u64;
            let mut sock = PathBuf::new();
            let mut config: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--capsule" if i + 1 < args.len() => {
                        capsule = args[i + 1].clone();
                        i += 2;
                    }
                    "--epoch" if i + 1 < args.len() => {
                        epoch = args[i + 1].parse().unwrap_or(1);
                        i += 2;
                    }
                    "--sock" if i + 1 < args.len() => {
                        sock = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--config" if i + 1 < args.len() => {
                        config = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for internal-shim");
            let res = rt.block_on(run_internal_shim_daemon_with_config(
                capsule, epoch, sock, config,
            ));
            return Some(if res.is_ok() { 0 } else { 1 });
        }

        if args.len() >= 3 && args[1] == "--helper-node-v1" {
            let state_dir = PathBuf::from(&args[2]);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for helper node v1");
            let code = rt.block_on(run_helper_node_v1(&state_dir));
            return Some(code);
        }

        None
    }

    fn write_executable_script(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create script parent dir");
        }
        fs::write(path, body).expect("write script");
        let mut perms = fs::metadata(path).expect("script metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod +x script");
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("mkdir dst");
        for entry in fs::read_dir(src).expect("read_dir src").flatten() {
            let ty = entry.file_type().expect("file_type");
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path);
            } else {
                fs::copy(entry.path(), &dst_path).expect("copy file");
            }
        }
    }

    async fn run_helper_node_v1(state_dir: &Path) -> i32 {
        let exe = std::env::current_exe().expect("current_exe");
        let drivers_root = state_dir.join("drivers");
        let custom_dir = state_dir.join("custom-drivers");
        let runtime_dir = state_dir.join("node-runtime");
        let cap_id = CapsuleId::new("cap_hot_upgrade");
        let shim_dir = runtime_dir.join("shims").join(&cap_id.0);
        let ws_dir = state_dir.join("workspace");
        let home_dir = state_dir.join("home");
        fs::create_dir_all(&ws_dir).expect("mkdir ws");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        fs::create_dir_all(&custom_dir).expect("mkdir custom_dir");

        // Install a real streaming agent script that emits 20 sequential JSONL events over ~1.4s
        let script_src = state_dir.join("stream-agent.sh");
        write_executable_script(
            &script_src,
            r#"#!/bin/sh
set -eu
echo '{"type":"system","session_id":"sess_stream_hot_upgrade_1"}'
i=1
while [ "$i" -le 20 ]; do
  printf '{"type":"output_text","text":"evt-%02d"}\n' "$i"
  sleep 0.07
  i=$((i + 1))
done
"#,
        );
        let mgr = DriverManager::new_with_system_dir(drivers_root.clone(), Some(custom_dir.clone()))
            .expect("DriverManager");
        mgr.install_driver("acp-jsonl", &script_src, None)
            .expect("install streaming acp-jsonl");

        let cfg = ShimBootstrapConfig {
            shim_instance_id: "shim_hot_upgrade_inst_1".to_owned(),
            capsule_id: cap_id.clone(),
            namespace: Namespace::new("ns-upgrade"),
            epoch: Epoch(3),
            workspace_dir: ws_dir.clone(),
            home_dir: home_dir.clone(),
            shim_dir: shim_dir.clone(),
            driver_name: "acp-jsonl".to_owned(),
            drivers_root,
            custom_manifest_dir: Some(custom_dir),
            ring_capacity: 128,
            worker_bin: None,
        };

        let client = DetachedShimClient::spawn_detached(&exe, cfg)
            .await
            .expect("spawn_detached");
        let status = client.status().await.expect("initial status");

        // Open an interactive PTY running /bin/sh inside the detached shim
        let _pty = client
            .open_pty("/bin/sh", vec![], 80, 24)
            .await
            .expect("open_pty");

        // Persist Capsule record in NodeOperationalJournal so Node v2 can also re-attach via recover_from_journal()
        let journal =
            NodeOperationalJournal::open(&state_dir.join("node-journal.sqlite")).expect("journal");
        let mut spec = karyon_schema::CapsuleSpec::minimal_for_test("upgrade");
        spec.namespace = Namespace::new("ns-upgrade");
        spec.agent.driver = "acp-jsonl".into();
        journal
            .upsert_capsule_with_spec(&JournalCapsuleRecord {
                capsule_id: cap_id.clone(),
                namespace: Namespace::new("ns-upgrade"),
                epoch: Epoch(3),
                budget_pool_id: karyon_schema::BudgetPoolId::new("pool-upgrade"),
                lifecycle: CapsuleLifecycle::Ready,
                branch: BranchStorageInfo {
                    capsule_id: cap_id.clone(),
                    family_baseline_id: "base-0".to_owned(),
                    family_baseline_path: state_dir.join("base-0"),
                    generation_id: "gen-0".to_owned(),
                    lower_dirs_top_first: Vec::new(),
                    upper_dir: ws_dir.clone(),
                    work_dir: state_dir.join("work"),
                    merged_root: ws_dir.clone(),
                    workspace_dir: ws_dir.clone(),
                    home_dir: home_dir.clone(),
                    effective_mount_options: "index=off".to_owned(),
                    readonly_mounts: Vec::new(),
                    quota_volume_path: None,
                    ancestor_generation_ids: Vec::new(),
                    disk_quota_mb: 512,
                    dm_thin_id: None,
                    dm_device_name: None,
                },
                last_checkpoint: None,
            }, &spec)
            .expect("upsert capsule");

        // Start async 20-event real subprocess turn!
        client
            .start_subprocess_turn_async(
                "run streaming upgrade proof",
                None,
                BTreeMap::new(),
            )
            .await
            .expect("start_subprocess_turn_async");

        // Wait until >= 5 events are in events.ring (TurnStarted + at least 4 OutputText) while turn is STILL running
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut mid_status = status.clone();
        while Instant::now() < deadline {
            mid_status = client.status().await.expect("mid status");
            if mid_status.ring_next_seq >= 6 && mid_status.active_turn_running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            mid_status.active_turn_running,
            "expected active turn to be running before SIGKILL"
        );
        assert!(
            mid_status.ring_next_seq >= 6,
            "expected >=5 events buffered before SIGKILL, got next_seq={}",
            mid_status.ring_next_seq
        );

        let marker = NodeV1ReadyMarker {
            node_v1_pid: std::process::id(),
            shim_pid: mid_status.pid,
            shim_instance_id: mid_status.shim_instance_id,
            sock_path: client.sock_path().to_path_buf(),
            events_before_ready: mid_status.ring_next_seq - 1,
        };
        let tmp_marker = state_dir.join("ready.json.tmp");
        let final_marker = state_dir.join("ready.json");
        fs::write(&tmp_marker, serde_json::to_vec(&marker).expect("ser marker"))
            .expect("write ready marker");
        fs::rename(&tmp_marker, &final_marker).expect("rename ready marker");

        // Stay alive until parent test SIGKILLs us!
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    async fn test_sigkill_node_hot_upgrade_and_pty_survival() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path();
        let exe = std::env::current_exe().expect("current_exe");

        // Spawn REAL separate OS process acting as `karyon-node` v1
        let mut node_v1 = Command::new(&exe)
            .arg("--helper-node-v1")
            .arg(state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn helper node v1");

        let ready_path = state_dir.join("ready.json");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for node v1 ready.json"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let marker: NodeV1ReadyMarker =
            serde_json::from_slice(&fs::read(&ready_path).expect("read ready.json"))
                .expect("parse ready.json");

        assert_ne!(
            marker.shim_pid, marker.node_v1_pid,
            "detached internal-shim must run in a separate OS PID from karyon-node"
        );
        // Verify genuine `setsid()` session leadership on Linux!
        let sid = unsafe { libc::getsid(marker.shim_pid as libc::pid_t) };
        assert_eq!(
            sid, marker.shim_pid as libc::pid_t,
            "detached internal-shim must be its own setsid() session leader (pid={}, sid={})",
            marker.shim_pid, sid
        );

        // Verify `oom_score_adj = -999` when running as root (production Linux host)
        if unsafe { libc::geteuid() } == 0 {
            let adj = fs::read_to_string(format!("/proc/{}/oom_score_adj", marker.shim_pid))
                .expect("read /proc/<shim_pid>/oom_score_adj")
                .trim()
                .parse::<i32>()
                .expect("parse oom_score_adj");
            assert_eq!(adj, -999, "detached internal-shim must set oom_score_adj=-999");
        }

        // === REAL SIGKILL OF `karyon-node` v1 MID-TURN ===
        let rc = unsafe { libc::kill(marker.node_v1_pid as libc::pid_t, libc::SIGKILL) };
        assert_eq!(rc, 0, "SIGKILL on node v1 must succeed");
        let wait_status = node_v1.wait().expect("reap SIGKILLed node v1");
        assert!(
            !wait_status.success(),
            "node v1 must have terminated via SIGKILL"
        );

        // Wait 350ms while `karyon-node` is COMPLETELY DEAD so events continue streaming to mmap ring!
        tokio::time::sleep(Duration::from_millis(350)).await;

        // === "RESTARTED `karyon-node` v2": Discover + Re-Attach ===
        let shims_root = state_dir.join("node-runtime/shims");
        let discovered = DetachedShimClient::discover_live_shims(&shims_root).await;
        assert_eq!(
            discovered.len(),
            1,
            "restarted node v2 must discover exactly 1 surviving detached shim"
        );
        assert_eq!(discovered[0].1.capsule_id, "cap_hot_upgrade");
        assert_eq!(discovered[0].1.pid, marker.shim_pid);
        assert_eq!(discovered[0].1.shim_instance_id, marker.shim_instance_id);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(discovered[0].1.oom_score_adj, Some(-999));
        }

        let client = DetachedShimClient::attach_existing(
            marker.sock_path.clone(),
            &CapsuleId::new("cap_hot_upgrade"),
            Some(Epoch(3)),
            Some(&marker.shim_instance_id),
        )
        .await
        .expect("attach_existing to surviving detached shim");

        // Also verify `KaryonNode::recover_from_journal()` seamlessly re-attaches to the surviving
        // detached shim WITHOUT killing or replacing it!
        let journal_v2 = Arc::new(
            NodeOperationalJournal::open(&state_dir.join("node-journal.sqlite"))
                .expect("reopen journal"),
        );
        let substrate_v2 = Arc::new(
            FakeMemorySubstrate::new(state_dir.join("substrate-v2"), journal_v2.clone())
                .expect("substrate_v2"),
        );
        let image_store_v2 = Arc::new(
            CasImageStore::new(
                state_dir.join("oci-cas"),
                64 * 1024 * 1024,
                vec![],
                Arc::new(HttpRegistryFetcher::new().expect("fetcher")),
            )
            .expect("cas"),
        );
        let signer = CapsuleTokenSigner::generate();
        let broker_v2 = Arc::new(
            CapsuleBrokerRegistry::new(signer, state_dir.join("run/broker")).expect("broker"),
        );
        let hub_v2 =
            Arc::new(CapsuleHubRegistry::new(state_dir.join("run/hub")).expect("hub"));
        let node_v2 = KaryonNode::new(
            NodeId::new("node-hot-upgrade"),
            state_dir.join("node-runtime"),
            substrate_v2,
            image_store_v2,
            journal_v2,
            broker_v2,
            hub_v2,
            None,
        )
        .expect("KaryonNode v2");
        let _ = node_v2
            .recover_from_journal()
            .await
            .expect("node v2 recover_from_journal");

        let attached_shim = node_v2
            .capsule_shim(&CapsuleId::new("cap_hot_upgrade"))
            .await
            .expect("node v2 must have re-attached cap_hot_upgrade");
        assert!(
            attached_shim.detached_client().is_some(),
            "recover_from_journal must re-attach as detached shim rather than spawning a fresh in-process shim"
        );
        assert_eq!(attached_shim.shim_instance_id(), marker.shim_instance_id);

        // Wait for the mid-flight subprocess turn to run cleanly to completion!
        let turn_res = client
            .wait_active_turn(Duration::from_secs(10))
            .await
            .expect("wait_active_turn after SIGKILL");
        assert_eq!(turn_res.exit_code, 0, "surviving subprocess turn exit_code");
        assert!(!turn_res.stalled, "streaming turn must not be marked stalled");
        assert_eq!(
            turn_res.session_id, "sess_stream_hot_upgrade_1",
            "session_id captured from live stdout stream"
        );

        // Verify ZERO lost events via BOTH direct client RPC and `node_v2` re-attached shim!
        let all_events = attached_shim
            .read_events_since_async(0)
            .await
            .expect("read_events_since_async");
        let output_texts: Vec<String> = all_events
            .iter()
            .filter_map(|e| match &e.payload {
                KaryonEventPayload::Agent(KaryonAgentEvent::OutputText { text }) => {
                    Some(text.clone())
                }
                _ => None,
            })
            .collect();
        let expected: Vec<String> = (1..=20).map(|i| format!("evt-{i:02}")).collect();
        assert_eq!(
            output_texts, expected,
            "ALL 20/20 events must survive karyon-node SIGKILL with ZERO lost events!"
        );
        // Verify strictly monotonic sequence numbers starting at 1 with no EvictionGap
        for (idx, ev) in all_events.iter().enumerate() {
            assert_eq!(ev.seq, (idx as u64) + 1);
            assert!(
                !matches!(ev.payload, KaryonEventPayload::EvictionGap { .. }),
                "unexpected EvictionGap in 128-slot ring"
            );
        }

        // Verify the interactive PTY master inside the detached shim ALSO survived SIGKILL!
        client
            .pty_resize(120, 40)
            .await
            .expect("pty_resize after SIGKILL");
        client
            .pty_write(b"echo PTY_SURVIVED_SIGKILL\n".to_vec())
            .await
            .expect("pty_write after SIGKILL");
        let mut pty_collected = String::new();
        let pty_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < pty_deadline && !pty_collected.contains("PTY_SURVIVED_SIGKILL") {
            let (chunk, _eof) = client.pty_read(4096, 300).await.expect("pty_read");
            if !chunk.is_empty() {
                pty_collected.push_str(&String::from_utf8_lossy(&chunk));
            }
        }
        assert!(
            pty_collected.contains("PTY_SURVIVED_SIGKILL"),
            "PTY session must remain live and interactive across karyon-node SIGKILL; got: {pty_collected:?}"
        );

        // Cleanly detach node_v2 first (proving stop_for_restart doesn't kill detached shim), then shut down shim
        node_v2.stop_for_restart().await;
        assert!(
            client.status().await.is_ok(),
            "stop_for_restart must leave detached shim alive"
        );
        client.shutdown().await.expect("clean shutdown detached shim");
        // Wait briefly for shim exit & socket unlink
        let unlink_deadline = Instant::now() + Duration::from_secs(3);
        while marker.sock_path.exists() && Instant::now() < unlink_deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !marker.sock_path.exists(),
            "shim.sock must be removed on clean Shutdown"
        );
        println!("  [PASS] test_sigkill_node_hot_upgrade_and_pty_survival (20/20 events, setsid, oom_score_adj=-999, PTY live)");
    }

    fn test_mmap_event_ring_persistence_and_eviction_gap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ring_path = tmp.path().join("events.ring");
        let ns = Namespace::new("ns-ring");
        let cap = CapsuleId::new("cap_ring");
        let ep = Epoch(2);

        {
            let mut ring = EventRingBuffer::open_mmap(&ring_path, 8).expect("open_mmap create");
            for i in 1..=12 {
                let seq = ring.push(
                    &ns,
                    &cap,
                    ep,
                    KaryonEventPayload::Agent(KaryonAgentEvent::OutputText {
                        text: format!("msg-{i}"),
                    }),
                );
                assert_eq!(seq, i);
            }
            assert_eq!(ring.next_seq(), 13);
            assert_eq!(ring.dropped_before_seq(), 4);
        }

        // Re-open mmap file completely fresh from disk!
        let reloaded = EventRingBuffer::open_mmap(&ring_path, 8).expect("open_mmap reload");
        assert_eq!(reloaded.next_seq(), 13);
        assert_eq!(reloaded.dropped_before_seq(), 4);

        let from_zero = reloaded.read_since(0, &ns, &cap, ep);
        assert_eq!(from_zero.len(), 9, "1 EvictionGap + 8 retained events");
        assert_eq!(
            from_zero[0].payload,
            KaryonEventPayload::EvictionGap {
                dropped_before_seq: 4
            }
        );
        let retained_seqs: Vec<u64> = from_zero[1..].iter().map(|e| e.seq).collect();
        assert_eq!(retained_seqs, vec![5, 6, 7, 8, 9, 10, 11, 12]);

        let from_six = reloaded.read_since(6, &ns, &cap, ep);
        assert_eq!(
            from_six.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![7, 8, 9, 10, 11, 12]
        );
        println!("  [PASS] test_mmap_event_ring_persistence_and_eviction_gap");
    }

    async fn test_graded_fork_native_fork_claude_code() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drivers_root = tmp.path().join("drivers");
        let mock_claude = tmp.path().join("mock-claude.sh");
        write_executable_script(
            &mock_claude,
            r#"#!/bin/sh
set -eu
RESUME_ID=""
FORK_SESSION=0
PROMPT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --resume)
      RESUME_ID="$2"
      shift 2
      ;;
    --fork-session)
      FORK_SESSION=1
      shift
      ;;
    -p)
      PROMPT="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

SESS_DIR="$HOME/.claude-sessions"
mkdir -p "$SESS_DIR"

if [ -n "$RESUME_ID" ] && [ "$FORK_SESSION" -eq 1 ]; then
  NEW_SID="claude_fork_${KARYON_CAPSULE_ID}"
  cp "$SESS_DIR/${RESUME_ID}.log" "$SESS_DIR/${NEW_SID}.log"
  printf '%s\n' "forked-from=${RESUME_ID} prompt=${PROMPT}" >> "$SESS_DIR/${NEW_SID}.log"
  printf '{"type":"system","session_id":"%s"}\n' "$NEW_SID"
  printf '{"type":"output_text","text":"native-fork-ok:%s->%s:%s"}\n' "$RESUME_ID" "$NEW_SID" "$PROMPT"
elif [ -n "$RESUME_ID" ]; then
  printf '%s\n' "resumed prompt=${PROMPT}" >> "$SESS_DIR/${RESUME_ID}.log"
  printf '{"type":"system","session_id":"%s"}\n' "$RESUME_ID"
  printf '{"type":"output_text","text":"resumed-ok:%s:%s"}\n' "$RESUME_ID" "$PROMPT"
else
  NEW_SID="claude_parent_s1"
  printf '%s\n' "init prompt=${PROMPT}" > "$SESS_DIR/${NEW_SID}.log"
  printf '{"type":"system","session_id":"%s"}\n' "$NEW_SID"
  printf '{"type":"output_text","text":"init-ok:%s:%s"}\n' "$NEW_SID" "$PROMPT"
fi
"#,
        );

        let mgr = DriverManager::new(drivers_root, None).expect("DriverManager");
        mgr.install_driver("claude-code", &mock_claude, None)
            .expect("install mock claude-code");

        let p_ws = tmp.path().join("parent/ws");
        let p_home = tmp.path().join("parent/home");
        fs::create_dir_all(&p_ws).expect("mkdir p_ws");
        fs::create_dir_all(&p_home).expect("mkdir p_home");

        let parent = mgr
            .instantiate_declarative(
                "claude-code",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_parent"),
                    epoch: Epoch(1),
                    workspace_dir: p_ws.clone(),
                    home_dir: p_home.clone(),
                },
            )
            .expect("instantiate parent claude-code");
        assert_eq!(parent.fork_strategy(), ForkStrategy::NativeFork);

        // Parent Turn 1
        let t1 = parent
            .run_subprocess_turn("plan refactor", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("parent turn 1");
        assert_eq!(t1.exit_code, 0);
        assert_eq!(t1.session_id, "claude_parent_s1");

        // Quiesce parent & simulate CoW branch clone into child
        let ckpt = parent
            .quiesce_for_fork(Duration::from_secs(5))
            .await
            .expect("parent quiesce_for_fork");
        assert_eq!(ckpt.session_id.as_deref(), Some("claude_parent_s1"));

        let c_ws = tmp.path().join("child/ws");
        let c_home = tmp.path().join("child/home");
        copy_dir_recursive(&p_ws, &c_ws);
        copy_dir_recursive(&p_home, &c_home);

        let child = mgr
            .instantiate_declarative(
                "claude-code",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_child"),
                    epoch: Epoch(2),
                    workspace_dir: c_ws.clone(),
                    home_dir: c_home.clone(),
                },
            )
            .expect("instantiate child claude-code");
        let child_branch = BranchContext {
            capsule_id: CapsuleId::new("cap_child"),
            epoch: Epoch(2),
            workspace_dir: c_ws.clone(),
            home_dir: c_home.clone(),
        };
        let resumed = child
            .resume(&ckpt, &child_branch)
            .await
            .expect("child resume");
        assert_ne!(
            resumed.session_id, "claude_parent_s1",
            "child session id must diverge from parent"
        );

        // Child Turn 2 MUST pass `--resume claude_parent_s1 --fork-session` and capture new child session_id!
        let ct2 = child
            .run_subprocess_turn("try approach B", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("child turn 2");
        assert_eq!(ct2.exit_code, 0);
        assert_eq!(ct2.used_fork_strategy, ForkStrategy::NativeFork);
        assert!(
            ct2.invoked_args.windows(3).any(|w| {
                w[0] == "--resume" && w[1] == "claude_parent_s1" && w[2] == "--fork-session"
            }),
            "child first post-fork turn must invoke --resume <parent_sid> --fork-session; args={:?}",
            ct2.invoked_args
        );
        assert_eq!(ct2.session_id, "claude_fork_cap_child");

        // Parent Turn 2 resumes parent's original session cleanly
        let pt2 = parent
            .run_subprocess_turn("try approach A", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("parent turn 2");
        assert_eq!(pt2.session_id, "claude_parent_s1");
        assert!(
            !pt2.invoked_args.contains(&"--fork-session".to_owned()),
            "parent must never invoke --fork-session"
        );

        // Child Turn 3 resumes its OWN forked session (NOT --fork-session again!)
        let ct3 = child
            .run_subprocess_turn("finish B", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("child turn 3");
        assert_eq!(ct3.session_id, "claude_fork_cap_child");
        assert!(
            !ct3.invoked_args.contains(&"--fork-session".to_owned()),
            "subsequent child turn must resume its own forked session without --fork-session"
        );
        assert!(
            ct3.invoked_args
                .windows(2)
                .any(|w| w[0] == "--resume" && w[1] == "claude_fork_cap_child"),
            "child turn 3 must pass --resume claude_fork_cap_child; args={:?}",
            ct3.invoked_args
        );

        // Verify zero cross-branch state pollution on disk!
        let parent_log =
            fs::read_to_string(p_home.join(".claude-sessions/claude_parent_s1.log")).expect("p log");
        let child_log = fs::read_to_string(c_home.join(".claude-sessions/claude_fork_cap_child.log"))
            .expect("c log");
        assert!(parent_log.contains("try approach A"));
        assert!(!parent_log.contains("try approach B"));
        assert!(child_log.contains("try approach B"));
        assert!(child_log.contains("finish B"));
        assert!(!child_log.contains("try approach A"));
        println!("  [PASS] test_graded_fork_native_fork_claude_code");
    }

    async fn test_graded_fork_local_rekey_and_transcript_handoff() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drivers_root = tmp.path().join("drivers");
        let mgr = DriverManager::new(drivers_root, None).expect("DriverManager");

        // === Part A: `opencode` (`ForkStrategy::LocalRekey`) ===
        let mock_opencode = tmp.path().join("mock-opencode.sh");
        write_executable_script(
            &mock_opencode,
            r#"#!/bin/sh
set -eu
SID="$KARYON_SESSION_ID"
PROMPT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --session)
      SID="$2"
      shift 2
      ;;
    --format)
      shift 2
      ;;
    run)
      shift
      ;;
    *)
      PROMPT="$1"
      shift
      ;;
  esac
done
mkdir -p "$HOME/.karyon-state/sessions"
DB="$HOME/.karyon-state/sessions/${SID}.json"
printf '%s\n' "cap=${KARYON_CAPSULE_ID} sid=${SID} prompt=${PROMPT}" >> "$DB"
printf '{"type":"system","session_id":"%s"}\n' "$SID"
printf '{"type":"output_text","text":"opencode:%s:%s"}\n' "$SID" "$PROMPT"
"#,
        );
        mgr.install_driver("opencode", &mock_opencode, None)
            .expect("install mock opencode");

        let op_p_ws = tmp.path().join("op_p/ws");
        let op_p_home = tmp.path().join("op_p/home");
        fs::create_dir_all(&op_p_ws).expect("mkdir");
        fs::create_dir_all(&op_p_home).expect("mkdir");
        let op_parent = mgr
            .instantiate_declarative(
                "opencode",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_op_parent"),
                    epoch: Epoch(1),
                    workspace_dir: op_p_ws.clone(),
                    home_dir: op_p_home.clone(),
                },
            )
            .expect("op_parent");
        assert_eq!(op_parent.fork_strategy(), ForkStrategy::LocalRekey);

        let ot1 = op_parent
            .run_subprocess_turn("seed opencode", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("op parent turn 1");
        assert_eq!(ot1.session_id, "sess_opencode_cap_op_parent");
        let ockpt = op_parent
            .quiesce_for_fork(Duration::from_secs(5))
            .await
            .expect("op quiesce");

        let op_c_ws = tmp.path().join("op_c/ws");
        let op_c_home = tmp.path().join("op_c/home");
        copy_dir_recursive(&op_p_ws, &op_c_ws);
        copy_dir_recursive(&op_p_home, &op_c_home);

        let op_child = mgr
            .instantiate_declarative(
                "opencode",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_op_child"),
                    epoch: Epoch(2),
                    workspace_dir: op_c_ws.clone(),
                    home_dir: op_c_home.clone(),
                },
            )
            .expect("op_child");
        let ores = op_child
            .resume(
                &ockpt,
                &BranchContext {
                    capsule_id: CapsuleId::new("cap_op_child"),
                    epoch: Epoch(2),
                    workspace_dir: op_c_ws.clone(),
                    home_dir: op_c_home.clone(),
                },
            )
            .await
            .expect("op child resume");
        assert_eq!(ores.session_id, "sess_opencode_cap_op_child");
        // LocalRekey must have cloned the parent's local session DB to the new child session ID!
        assert!(
            op_c_home
                .join(".karyon-state/sessions/sess_opencode_cap_op_child.json")
                .exists(),
            "LocalRekey must clone local session DB under child session ID"
        );

        let opt2 = op_parent
            .run_subprocess_turn("parent-only-op", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("op parent turn 2");
        let oct2 = op_child
            .run_subprocess_turn("child-only-op", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("op child turn 2");
        assert_ne!(opt2.session_id, oct2.session_id);
        assert!(
            oct2.invoked_args
                .windows(2)
                .any(|w| w[0] == "--session" && w[1] == "sess_opencode_cap_op_child"),
            "child opencode turn must pass rekeyed --session id; args={:?}",
            oct2.invoked_args
        );
        let p_db = fs::read_to_string(
            op_p_home.join(".karyon-state/sessions/sess_opencode_cap_op_parent.json"),
        )
        .expect("p_db");
        let c_db = fs::read_to_string(
            op_c_home.join(".karyon-state/sessions/sess_opencode_cap_op_child.json"),
        )
        .expect("c_db");
        assert!(p_db.contains("seed opencode") && p_db.contains("parent-only-op"));
        assert!(!p_db.contains("child-only-op"));
        assert!(c_db.contains("seed opencode") && c_db.contains("child-only-op"));
        assert!(!c_db.contains("parent-only-op"));

        // === Part B: `codex` (`ForkStrategy::TranscriptHandoff`) ===
        let mock_codex = tmp.path().join("mock-codex.sh");
        write_executable_script(
            &mock_codex,
            r#"#!/bin/sh
set -eu
IS_RESUME=0
RESUME_TARGET=""
for arg in "$@"; do
  if [ "$IS_RESUME" -eq 1 ] && [ -z "$RESUME_TARGET" ]; then
    RESUME_TARGET="$arg"
  fi
  if [ "$arg" = "resume" ]; then
    IS_RESUME=1
  fi
done

if [ -n "${KARYON_FORK_HANDOFF_FILE:-}" ]; then
  # Must NOT have received parent's cloud session via `resume`!
  if [ "$IS_RESUME" -eq 1 ]; then
    echo '{"type":"tool_error","tool":"codex","error_fingerprint":"COLLISION"}' >&2
    exit 99
  fi
  NEW_SID="codex_cloud_fresh_${KARYON_CAPSULE_ID}"
  printf '{"type":"system","session_id":"%s"}\n' "$NEW_SID"
  printf '{"type":"output_text","text":"handoff-seeded:%s:file=%s"}\n' "$NEW_SID" "$KARYON_FORK_HANDOFF_FILE"
elif [ "$IS_RESUME" -eq 1 ]; then
  printf '{"type":"system","session_id":"%s"}\n' "$RESUME_TARGET"
  printf '{"type":"output_text","text":"codex-resumed:%s"}\n' "$RESUME_TARGET"
else
  NEW_SID="codex_cloud_parent_99"
  printf '{"type":"system","session_id":"%s"}\n' "$NEW_SID"
  printf '{"type":"output_text","text":"codex-init:%s"}\n' "$NEW_SID"
fi
"#,
        );
        mgr.install_driver("codex", &mock_codex, None)
            .expect("install mock codex");

        let cx_p_ws = tmp.path().join("cx_p/ws");
        let cx_p_home = tmp.path().join("cx_p/home");
        fs::create_dir_all(&cx_p_ws).expect("mkdir");
        fs::create_dir_all(&cx_p_home).expect("mkdir");
        let cx_parent = mgr
            .instantiate_declarative(
                "codex",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_cx_parent"),
                    epoch: Epoch(1),
                    workspace_dir: cx_p_ws.clone(),
                    home_dir: cx_p_home.clone(),
                },
            )
            .expect("cx_parent");
        assert_eq!(cx_parent.fork_strategy(), ForkStrategy::TranscriptHandoff);

        let cxt1 = cx_parent
            .run_subprocess_turn(
                "diagnose memory leak",
                None,
                &BTreeMap::new(),
                None,
                None,
                |_| {},
            )
            .await
            .expect("codex parent turn 1");
        assert_eq!(cxt1.session_id, "codex_cloud_parent_99");
        let cx_ckpt = cx_parent
            .quiesce_for_fork(Duration::from_secs(5))
            .await
            .expect("codex quiesce");

        let cx_c_ws = tmp.path().join("cx_c/ws");
        let cx_c_home = tmp.path().join("cx_c/home");
        copy_dir_recursive(&cx_p_ws, &cx_c_ws);
        copy_dir_recursive(&cx_p_home, &cx_c_home);

        let cx_child = mgr
            .instantiate_declarative(
                "codex",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_cx_child"),
                    epoch: Epoch(2),
                    workspace_dir: cx_c_ws.clone(),
                    home_dir: cx_c_home.clone(),
                },
            )
            .expect("cx_child");
        let cx_res = cx_child
            .resume(
                &cx_ckpt,
                &BranchContext {
                    capsule_id: CapsuleId::new("cap_cx_child"),
                    epoch: Epoch(2),
                    workspace_dir: cx_c_ws.clone(),
                    home_dir: cx_c_home.clone(),
                },
            )
            .await
            .expect("codex child resume");
        assert_ne!(cx_res.session_id, "codex_cloud_parent_99");

        // Verify structured Markdown handoff seed file was written with pre-fork turn transcript!
        let seed_path = cx_c_home.join(".karyon-state/fork-seed.md");
        assert!(seed_path.exists(), "fork-seed.md must be created on TranscriptHandoff");
        let seed_md = fs::read_to_string(&seed_path).expect("read fork-seed.md");
        assert!(
            seed_md.contains("diagnose memory leak") && seed_md.contains("codex_cloud_parent_99"),
            "fork-seed.md must contain parent turn transcript & provenance; got: {seed_md}"
        );
        let mut observed = None;
        cx_child
            .run_subprocess_turn_with_launcher(
                "inspect handoff",
                karyon_drivers::manifest::SubprocessTurnOptions {
                    guest_home_dir: Some(Path::new("/home/agent")),
                    guest_cwd: Some(Path::new("/workspace")),
                    ..Default::default()
                },
                |spec| {
                    observed = Some(spec);
                    Err(karyon_drivers::DriverError::TurnFailed(
                        "capture only".into(),
                    ))
                },
                None,
                None,
                |_| {},
            )
            .await
            .expect_err("capture the guest launch without consuming fork state");
        let launch = observed.expect("guest launch");
        assert_eq!(launch.program, "codex");
        assert_eq!(launch.cwd, Path::new("/workspace"));
        assert_eq!(launch.home_dir, Path::new("/home/agent"));
        assert_eq!(launch.env["HOME"], "/home/agent");
        let visible_handoff = "/home/agent/.karyon-state/fork-seed.md";
        assert_eq!(launch.env["KARYON_FORK_HANDOFF_FILE"], visible_handoff);
        let rendered = launch.args.last().expect("guest prompt");
        assert!(rendered.contains(&seed_md) && rendered.contains(visible_handoff));
        assert!(!rendered.contains(cx_c_home.to_str().expect("host HOME path")));

        let cx_ct2 = cx_child
            .run_subprocess_turn(
                "implement fix option 2",
                None,
                &BTreeMap::new(),
                None,
                None,
                |_| {},
            )
            .await
            .expect("codex child turn 2");
        assert_eq!(cx_ct2.exit_code, 0);
        assert_eq!(cx_ct2.used_fork_strategy, ForkStrategy::TranscriptHandoff);
        assert_eq!(cx_ct2.handoff_file_used.as_deref(), Some(seed_path.as_path()));
        assert!(
            !cx_ct2.invoked_args.contains(&"resume".to_owned())
                && !cx_ct2.invoked_args.contains(&"codex_cloud_parent_99".to_owned()),
            "TranscriptHandoff child MUST NOT pass parent's upstream cloud session to resume; args={:?}",
            cx_ct2.invoked_args
        );
        assert_eq!(cx_ct2.session_id, "codex_cloud_fresh_cap_cx_child");

        // Parent Turn 2 continues its own cloud session cleanly
        let cx_pt2 = cx_parent
            .run_subprocess_turn(
                "implement fix option 1",
                None,
                &BTreeMap::new(),
                None,
                None,
                |_| {},
            )
            .await
            .expect("codex parent turn 2");
        assert_eq!(cx_pt2.session_id, "codex_cloud_parent_99");
        println!("  [PASS] test_graded_fork_local_rekey_and_transcript_handoff");
    }

    async fn test_byo_custom_toml_driver_and_exec_sessionless() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drivers_root = tmp.path().join("drivers");
        let custom_dir = tmp.path().join("etc-drivers.d");
        fs::create_dir_all(&custom_dir).expect("mkdir custom_dir");

        let byo_script = tmp.path().join("my-byo-agent.sh");
        write_executable_script(
            &byo_script,
            r#"#!/bin/sh
set -eu
printf '{"type":"system","session_id":"byo_sess_42"}\n'
printf '{"type":"output_text","text":"byo-hello:%s"}\n' "$1"
"#,
        );
        let manifest_toml = format!(
            r#"
name = "my-byo-agent"
driver_version = "1.0.0"
binary = "{}"
binary_version = "byo-1.0.0"
session_format_version = "byo.v1"
output_protocol = "acp-jsonl"
supports_session_fork = true
fork_strategy = "local_rekey"
turn_args = ["{{{{prompt}}}}"]
resume_args = []
"#,
            byo_script.display()
        );
        fs::write(custom_dir.join("my-byo-agent.toml"), manifest_toml).expect("write BYO toml");

        let exe = std::env::current_exe().expect("current_exe");
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&home).expect("mkdir home");

        // Run the BYO driver inside a REAL detached `setsid` `internal-shim`!
        let cfg = ShimBootstrapConfig {
            shim_instance_id: "shim_byo_1".to_owned(),
            capsule_id: CapsuleId::new("cap_byo"),
            namespace: Namespace::new("ns-byo"),
            epoch: Epoch(1),
            workspace_dir: ws.clone(),
            home_dir: home.clone(),
            shim_dir: tmp.path().join("shims/cap_byo"),
            driver_name: "my-byo-agent".to_owned(),
            drivers_root: drivers_root.clone(),
            custom_manifest_dir: Some(custom_dir.clone()),
            ring_capacity: 64,
            worker_bin: None,
        };
        let client = DetachedShimClient::spawn_detached(&exe, cfg)
            .await
            .expect("spawn detached BYO shim");
        let res = client
            .run_subprocess_turn_sync("ship-it", None, BTreeMap::new())
            .await
            .expect("BYO subprocess turn");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.session_id, "byo_sess_42");
        assert!(res.response.contains("byo-hello:ship-it"));
        client.shutdown().await.expect("shutdown BYO shim");

        // Also verify built-in `exec` sessionless driver runs real `/bin/sh -lc`
        let mgr = DriverManager::new_with_system_dir(drivers_root, Some(custom_dir))
            .expect("DriverManager");
        let exec_drv = mgr
            .instantiate_declarative(
                "exec",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_exec"),
                    epoch: Epoch(1),
                    workspace_dir: ws,
                    home_dir: home,
                },
            )
            .expect("instantiate exec");
        let exec_res = exec_drv
            .run_subprocess_turn("echo exec-real-ok", None, &BTreeMap::new(), None, None, |_| {})
            .await
            .expect("exec subprocess turn");
        assert_eq!(exec_res.exit_code, 0);
        assert!(exec_res.response.contains("exec-real-ok"));
        let explicit = vec!["-c".to_owned(), "exec >&- 2>&-; exec sleep 5".to_owned()];
        let agent_args = ["unused argument".to_owned()];
        let wait = exec_drv.run_subprocess_turn_with_launcher(
            "unused prompt",
            karyon_drivers::manifest::SubprocessTurnOptions {
                agent_args: &agent_args,
                override_args: Some(&explicit),
                timeout: Some(Duration::from_millis(100)),
                ..Default::default()
            },
            |launch| {
                assert_eq!(launch.args, explicit);
                karyon_drivers::manifest::spawn_host_turn_process(launch)
            },
            None,
            None,
            |_| {},
        );
        let error = tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .expect("timeout remains active after stdout and stderr reach EOF")
            .expect_err("silent child is still running");
        assert!(error.to_string().contains("turn timed out after 100ms"));
        let exec_ckpt = exec_drv
            .quiesce_for_fork(Duration::from_secs(2))
            .await
            .expect("exec sessionless quiesce");
        assert!(exec_ckpt.sessionless);
        println!("  [PASS] test_byo_custom_toml_driver_and_exec_sessionless");
    }

    async fn test_stall_detector_halts_4x_repeating_tool_error_subprocess() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drivers_root = tmp.path().join("drivers");
        let counter_file = tmp.path().join("iterations.count");
        let looping_script = tmp.path().join("looping-agent.sh");
        write_executable_script(
            &looping_script,
            &format!(
                r#"#!/bin/sh
set -eu
i=1
while [ "$i" -le 12 ]; do
  printf '%s\n' "$i" >> "{}"
  echo '{{"type":"tool_error","tool":"bash","command":"cargo test","error_fingerprint":"E0425_repeating_loop"}}'
  sleep 0.08
  i=$((i + 1))
done
"#,
                counter_file.display()
            ),
        );

        let mgr = DriverManager::new(drivers_root.clone(), None).expect("DriverManager");
        mgr.install_driver("acp-jsonl", &looping_script, None)
            .expect("install looping acp-jsonl");

        // Verify BOTH direct `DeclarativeDriver::run_subprocess_turn` AND via detached `internal-shim`!
        let exe = std::env::current_exe().expect("current_exe");
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&home).expect("mkdir home");

        let cfg = ShimBootstrapConfig {
            shim_instance_id: "shim_stall_1".to_owned(),
            capsule_id: CapsuleId::new("cap_stall"),
            namespace: Namespace::new("ns-stall"),
            epoch: Epoch(1),
            workspace_dir: ws.clone(),
            home_dir: home.clone(),
            shim_dir: tmp.path().join("shims/cap_stall"),
            driver_name: "acp-jsonl".to_owned(),
            drivers_root: drivers_root.clone(),
            custom_manifest_dir: None,
            ring_capacity: 64,
            worker_bin: None,
        };
        let client = DetachedShimClient::spawn_detached(&exe, cfg)
            .await
            .expect("spawn detached stall shim");

        let res = client
            .run_subprocess_turn_sync("loop forever", None, BTreeMap::new())
            .await
            .expect("start_subprocess_turn stall");
        assert!(
            res.stalled,
            "StallDetector must halt 4x repeating tool-error real subprocess!"
        );
        assert!(
            res.stall_reason.is_some(),
            "stall_reason must explain repeating tool error"
        );

        // Verify the looping subprocess was KILLED early on 4th error (well before 12 iterations!)
        tokio::time::sleep(Duration::from_millis(120)).await;
        let iterations = fs::read_to_string(&counter_file)
            .expect("read iterations.count")
            .lines()
            .count();
        assert!(
            (4..=6).contains(&iterations),
            "looping subprocess must be killed immediately at 4th error (not run all 12 iterations); ran {iterations}"
        );

        // Verify `KaryonAgentEvent::StallDetected` was pushed into `events.ring`!
        let ring_events = client.read_events(0).await.expect("read_events");
        let has_stall_event = ring_events.iter().any(|e| {
            matches!(
                e.payload,
                KaryonEventPayload::Agent(KaryonAgentEvent::StallDetected { .. })
            )
        });
        assert!(
            has_stall_event,
            "events.ring must contain KaryonAgentEvent::StallDetected; got {ring_events:?}"
        );

        client.shutdown().await.expect("shutdown stall shim");

        // Also sanity-check direct `StallDetector` invocation on `DeclarativeDriver`
        let drv = mgr
            .instantiate_declarative(
                "acp-jsonl",
                DriverBootstrapCtx {
                    capsule_id: CapsuleId::new("cap_stall_direct"),
                    epoch: Epoch(1),
                    workspace_dir: ws,
                    home_dir: home,
                },
            )
            .expect("instantiate direct");
        let mut detector = StallDetector::default();
        let direct_res = drv
            .run_subprocess_turn(
                "loop direct",
                None,
                &BTreeMap::new(),
                Some(&mut detector),
                None,
                |_| {},
            )
            .await
            .expect("direct stall run");
        assert!(direct_res.stalled);
        println!(
            "  [PASS] test_stall_detector_halts_4x_repeating_tool_error_subprocess (killed at iteration {iterations}/12)"
        );
    }

    pub fn run_all() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio test runtime");
        println!("Running Ticket 06 integration suite (shim_hot_upgrade_and_real_drivers):");
        test_mmap_event_ring_persistence_and_eviction_gap();
        rt.block_on(async {
            test_sigkill_node_hot_upgrade_and_pty_survival().await;
            test_graded_fork_native_fork_claude_code().await;
            test_graded_fork_local_rekey_and_transcript_handoff().await;
            test_byo_custom_toml_driver_and_exec_sessionless().await;
            test_stall_detector_halts_4x_repeating_tool_error_subprocess().await;
        });
        #[cfg(target_os = "linux")]
        rt.block_on(super::resident_turns::run());
        println!("Shim and driver integration suite passed.");
    }
}


#[cfg(target_os = "linux")]
#[path = "../../karyon-control/tests/support/daemon_cluster.rs"]
mod daemon_cluster;

#[cfg(target_os = "linux")]
mod resident_turns {
    use super::daemon_cluster::{DaemonCluster, IMAGE, write_image};
    use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
    use karyon_control::{
        AcquireApiResponse, ControlService, StateEngine, TurnApiResponse, build_http_router,
    };
    use karyon_node::{CapsuleShim, DetachedShimClient, DetachedShimRuntimeConfig, KaryonNode};
    use karyon_oci::{CasImageStore, CountingFakeRegistry};
    use karyon_schema::{
        CapsuleId, CapsuleSpec, ControlToNodeFrame, Epoch, ForkKey, ForkRequestParams,
        JobNodeOperation, KaryonAgentEvent, KaryonEvent, KaryonEventPayload, Namespace, NodeId,
        NodeToControlFrame, ServiceDelivery, SystemClock,
    };
    use karyon_substrate::{
        CapsuleContainerInfo, DEFAULT_CGROUP_SLICE, LinuxNamespaceAdapter, NodeOperationalJournal,
        QuotaBackingMode, Substrate,
    };
    use std::{collections::BTreeSet, fs, path::Path, sync::Arc, time::Duration};
    use tokio::{
        sync::mpsc,
        time::{sleep, timeout},
    };

    const FINGERPRINT: &str = r#"
set -eu
[ "$$" -gt 1 ] && [ -d /proc/1 ] || exit 91
while read -r key value rest; do
    case "$key" in Uid:) uid=$value;; Gid:) gid=$value;; Seccomp:) seccomp=$value;; esac
done < /proc/self/status
while IFS= read -r membership; do
    case "$membership" in 0::*) cgroup=$membership;; esac
done < /proc/self/cgroup
printf 'uid=%s gid=%s cwd=%s HOME=%s seccomp=%s cgroup=%s' "$uid" "$gid" "$(pwd)" "$HOME" "$seccomp" "$cgroup"
for ns in pid mnt net ipc uts; do printf ' %s' "$(readlink "/proc/self/ns/$ns")"; done
printf '\n'
"#;
    const SLEEP_TREE: &str = "trap '' HUP; sleep 60 & sleep 60 & wait";
    const RESTART_TURN: &str = r#"
set -eu
printf 'started\n' >>restart.log
attempts=0
until [ -f restart.resume ]; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 900 ] || exit 92
    sleep 0.05
done
printf 'finished\n' >>restart.log
printf 'resumed\n'
"#;

    struct Fixture {
        _dir: tempfile::TempDir,
        node: Arc<KaryonNode>,
        control: Arc<ControlService>,
        adapter: Arc<LinuxNamespaceAdapter>,
        http: reqwest::Client,
        base: String,
        tx: mpsc::UnboundedSender<ControlToNodeFrame>,
        replies: mpsc::UnboundedReceiver<NodeToControlFrame>,
        node_task: tokio::task::JoinHandle<()>,
        http_task: tokio::task::JoinHandle<()>,
    }

    impl Fixture {
        async fn start() -> Self {
            let dir = tempfile::tempdir_in("/tmp").expect("native temporary directory");
            let root = dir.path();
            let exe = std::env::current_exe().expect("init-capable test executable");
            let journal = Arc::new(NodeOperationalJournal::open(&root.join("node.db")).unwrap());
            let adapter = Arc::new(
                LinuxNamespaceAdapter::new_with_init_binary(
                    root.join("sub"),
                    journal.clone(),
                    QuotaBackingMode::DirectoryTracked,
                    DEFAULT_CGROUP_SLICE,
                    Some(exe.clone()),
                )
                .unwrap(),
            );
            let image = root.join("image.tar");
            write_image(
                &image,
                &[
                    "/bin/sh",
                    "/usr/bin/readlink",
                    "/bin/sleep",
                    "/usr/bin/stty",
                ],
            );
            let store = Arc::new(
                CasImageStore::new(
                    root.join("cas"),
                    128 << 20,
                    vec![],
                    Arc::new(CountingFakeRegistry::empty()),
                )
                .unwrap(),
            );
            store
                .import_docker_archive_as(&image, Some(IMAGE))
                .await
                .unwrap();
            let engine = Arc::new(
                StateEngine::open(&root.join("control.db"), Arc::new(SystemClock)).unwrap(),
            );
            let signer = CapsuleTokenSigner::generate();
            let control = ControlService::new(engine, signer.clone());
            let sockets = root.join("run/capsules");
            let node = KaryonNode::new(
                NodeId::new("unified-turn-node"),
                root.join("node"),
                adapter.clone(),
                store,
                journal,
                Arc::new(CapsuleBrokerRegistry::new(signer, sockets).unwrap()),
                KaryonNode::production_hub(root).unwrap(),
                None,
            )
            .unwrap();
            node.enable_detached_shims(DetachedShimRuntimeConfig {
                shim_bin: exe,
                drivers_root: root.join("drivers"),
                custom_manifest_dir: None,
            });
            node.start_runtime(root, [7; 32]).await.unwrap();
            let (tx, from_control) = mpsc::unbounded_channel();
            let (to_control, from_node) = mpsc::unbounded_channel();
            let (tap, mut frames) = mpsc::unbounded_channel();
            let (reply_tx, replies) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(frame) = frames.recv().await {
                    // Observe the two workload protocol operations issued directly by this fixture.
                    let destination = match &frame {
                        NodeToControlFrame::JobStepResult { request_id, .. }
                        | NodeToControlFrame::TurnResult { request_id, .. }
                            if request_id == "fingerprint" =>
                        {
                            &reply_tx
                        }
                        _ => &to_control,
                    };
                    if destination.send(frame).is_err() {
                        break;
                    }
                }
            });
            control
                .attach_node(
                    node.node_id().clone(),
                    node.instance_id().into(),
                    tx.clone(),
                    from_node,
                )
                .unwrap();
            let node_task = node.spawn_control_loop(tap, from_control, vec![]);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let router = build_http_router(control.clone());
            let http_task = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            timeout(Duration::from_secs(10), async {
                while !node.readiness_snapshot().ready {
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("node received a live lease");
            Self {
                _dir: dir,
                node,
                control,
                adapter,
                base,
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                tx,
                replies,
                node_task,
                http_task,
            }
        }

        async fn post_turn(&self, id: &CapsuleId, prompt: &str) -> reqwest::Response {
            self.http
                .post(format!("{}/v1/capsules/{id}/turns", self.base))
                .json(&serde_json::json!({"prompt": prompt}))
                .send()
                .await
                .expect("public turns response")
        }

        async fn turn(&self, id: &CapsuleId, prompt: &str) -> TurnApiResponse {
            self.post_turn(id, prompt)
                .await
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap()
        }

        async fn workload(&mut self, frame: ControlToNodeFrame) -> NodeToControlFrame {
            self.tx.send(frame).unwrap();
            timeout(Duration::from_secs(15), self.replies.recv())
                .await
                .expect("workload response")
                .unwrap()
        }

        async fn check_workloads(
            &mut self,
            id: &CapsuleId,
            epoch: Epoch,
            expected: &str,
            first_seq: u64,
        ) {
            let service_result = self
                .workload(ControlToNodeFrame::RunTurn {
                    request_id: "fingerprint".into(),
                    capsule_id: id.clone(),
                    prompt: "probe".into(),
                    write_file: None,
                    service_delivery: Some(ServiceDelivery { epoch, through: 37 }),
                    recover_result: false,
                })
                .await;
            match service_result {
                NodeToControlFrame::TurnResult {
                    ok: true,
                    turn_seq: 37,
                    output: Some(text),
                    ..
                } => assert_eq!(text, expected),
                other => panic!("service delivery failed: {other:?}"),
            }
            let job_frame = |operation| ControlToNodeFrame::JobStep {
                request_id: "fingerprint".into(),
                job_id: "job_12345678901234567890123456789012".into(),
                capsule_id: id.clone(),
                epoch,
                operation,
            };
            let pinned = self
                .workload(job_frame(JobNodeOperation::PinBaseline {
                    protected_test_paths: vec![],
                }))
                .await;
            assert!(
                matches!(
                    pinned,
                    NodeToControlFrame::JobStepResult { result: Ok(_), .. }
                ),
                "pin baseline: {pinned:?}"
            );
            let candidate = job_frame(JobNodeOperation::RunCandidateTurn {
                index: 0,
                prompt: "job".into(),
                driver: None,
                model: None,
                args: None,
            });
            for _ in 0..2 {
                match self.workload(candidate.clone()).await {
                    NodeToControlFrame::JobStepResult {
                        result: Ok(bytes), ..
                    } => {
                        assert_eq!(
                            serde_json::from_slice::<u64>(&bytes).unwrap(),
                            first_seq + 2
                        );
                    }
                    other => panic!("candidate turn failed: {other:?}"),
                }
            }
            let workspace = self.node.capsule_branch(id).await.unwrap().workspace_dir;
            assert_eq!(
                fs::read_to_string(workspace.join("job-runs")).unwrap(),
                format!("{expected}\n")
            );
        }

        async fn fingerprint(&self, id: &CapsuleId) -> (CapsuleContainerInfo, String) {
            let info = self
                .adapter
                .capsule_container_info(id)
                .await
                .expect("resident PID 1");
            let result = self
                .control
                .exec_command(id, vec!["/bin/sh".into(), "-c".into(), FINGERPRINT.into()])
                .await
                .unwrap();
            assert_eq!(result.exit_code, 0, "guest exec: {}", result.stderr);
            let proc_dir = format!("/proc/{}", info.pid1_host);
            let memberships = fs::read_to_string(format!("{proc_dir}/cgroup")).unwrap();
            let cgroup = memberships
                .lines()
                .find(|s| s.starts_with("0::"))
                .expect("v2 cgroup");
            let mut expected = format!(
                "uid=1000 gid=1000 cwd=/workspace HOME=/home/agent seccomp=2 cgroup={cgroup}"
            );
            for ns in ["pid", "mnt", "net", "ipc", "uts"] {
                expected.push(' ');
                expected.push_str(
                    fs::read_link(format!("{proc_dir}/ns/{ns}"))
                        .unwrap()
                        .to_str()
                        .unwrap(),
                );
            }
            assert_eq!(result.stdout.trim_end(), expected);
            (info, expected)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.http_task.abort();
            self.node_task.abort();
        }
    }

    fn group_tasks(path: &Path) -> BTreeSet<u32> {
        fs::read_to_string(path.join("cgroup.procs"))
            .unwrap()
            .lines()
            .map(|s| s.parse().unwrap())
            .collect()
    }

    async fn check_pty(shim: &CapsuleShim, expected: &str, cgroup: &Path, resident: u32) {
        let script = format!("trap '' HUP; read -r go; stty size; {FINGERPRINT}\nsleep 60 & wait");
        let pty = shim
            .open_pty("/bin/sh", vec!["-c".into(), script], 80, 24)
            .await
            .unwrap();
        let client = shim.detached_client().expect("detached shim");
        assert_ne!(pty, resident);
        shim.pty_resize(112, 39).await.unwrap();
        shim.pty_write(b"go\n".to_vec()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            let mut received = Vec::new();
            loop {
                let (bytes, eof) = shim.pty_read(4096, 50).await.unwrap();
                received.extend(bytes);
                let text = String::from_utf8_lossy(&received);
                if text.contains(expected)
                    && text.contains("39 112")
                    && group_tasks(cgroup).len() >= 4
                {
                    break;
                }
                assert!(!eof, "incomplete PTY output: {text}");
            }
        })
        .await
        .expect("PTY fingerprint, resize and background child");
        shim.close_pty_async().await.unwrap();
        assert!(
            !Path::new(&format!("/proc/{pty}")).exists(),
            "leaked PTY guest"
        );
        let shim_pid = client.initial_status().pid;
        assert_eq!(group_tasks(cgroup), BTreeSet::from([resident, shim_pid]));
        let master = fs::read_dir(format!("/proc/{shim_pid}/fd"))
            .unwrap()
            .filter_map(|fd| fs::read_link(fd.ok()?.path()).ok())
            .any(|target| target.ends_with("ptmx"));
        assert!(!master, "detached shim retained its PTY master");
    }

    #[derive(Clone, Copy, Debug)]
    enum NodeFault {
        Sigkill,
        Sigterm,
        SigkillUntilLeaseExpires,
    }

    pub(super) async fn run() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        if std::env::var_os("KARYON_RELEASE_BINARY").is_some() {
            for fault in [
                NodeFault::Sigkill,
                NodeFault::Sigterm,
                NodeFault::SigkillUntilLeaseExpires,
            ] {
                timeout(Duration::from_secs(60), restart_daemon(fault))
                    .await
                    .expect("real Node restart and Capsule cleanup");
                println!("  [PASS] resident turn during Node {fault:?}");
            }
        }
        let mut fixture = Fixture::start().await;
        use futures::FutureExt;
        let result = std::panic::AssertUnwindSafe(exercise_capsule(&mut fixture))
            .catch_unwind()
            .await;
        // Drain this fixture's real kernel resources even when an assertion fails.
        for record in fixture.node.journal().load_capsules().unwrap() {
            if record.lifecycle != karyon_schema::CapsuleLifecycle::Released {
                let _ = fixture
                    .control
                    .release_capsule(&record.capsule_id, &record.namespace)
                    .await;
            }
        }
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn completed_turns(events: &[KaryonEvent]) -> Vec<u64> {
        events
            .iter()
            .filter_map(|event| match &event.payload {
                KaryonEventPayload::Agent(KaryonAgentEvent::TurnCompleted { turn_seq, .. }) => {
                    Some(*turn_seq)
                }
                _ => None,
            })
            .collect()
    }

    async fn wait_for_started(cluster: &DaemonCluster, log: &str) {
        timeout(Duration::from_secs(6), async {
            loop {
                let response = cluster.client.get(log).send().await.unwrap();
                if response.status().is_success() && response.text().await.unwrap() == "started\n" {
                    return;
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "Node did not serve the in-flight marker: {}",
                cluster.log("n1")
            )
        });
    }

    fn check_orphan_egress(id: &CapsuleId, shim_pid: u32) {
        let group = Path::new("/sys/fs/cgroup").join(DEFAULT_CGROUP_SLICE).join(&id.0);
        let inode = karyon_substrate::cgroup_inode_id(&group).unwrap().to_string();
        let hooks: BTreeSet<_> = fs::read_dir(format!("/proc/{shim_pid}/fdinfo"))
            .unwrap()
            .filter_map(|entry| fs::read_to_string(entry.ok()?.path()).ok())
            .filter_map(|info| {
                let field = |key: &str| info.lines().find_map(|line| line.strip_prefix(key)).map(str::trim);
                if field("link_type:")? != "cgroup" || field("cgroup_id:")? != inode {
                    return None;
                }
                field("attach_type:")?.parse::<u32>().ok()
            })
            .collect();
        // Linux BPF_CGROUP_INET4_CONNECT and BPF_CGROUP_UDP4_SENDMSG must both
        // survive the Node process, even when the host has no mounted bpffs.
        assert_eq!(hooks, BTreeSet::from([10, 14]));
    }

    async fn check_orphan_fenced(cluster: &DaemonCluster, id: &CapsuleId, shim_pid: u32) {
        let deadline =
            NodeOperationalJournal::open(&cluster.dir.path().join("n1/node-journal.sqlite"))
                .unwrap()
                .runtime_lease()
                .unwrap()
                .expect("issued Node lease")
                .1;
        let group = Path::new("/sys/fs/cgroup")
            .join(DEFAULT_CGROUP_SLICE)
            .join(&id.0);
        let freeze = group.join("cgroup.freeze");
        assert_eq!(fs::read_to_string(&freeze).unwrap().trim(), "0");
        let remaining = deadline - karyon_schema::Clock::now_ms(&SystemClock);
        assert!(remaining > 0, "the Node must die before its lease expires");
        sleep(Duration::from_millis(remaining as u64)).await;
        timeout(Duration::from_secs(2), async {
            while !karyon_node::parse_cgroup_events_frozen(
                &fs::read_to_string(group.join("cgroup.events")).unwrap(),
            ) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("without a Node the resident tree must freeze when its lease expires");
        assert_eq!(fs::read_to_string(freeze).unwrap().trim(), "1");
        let frozen = group_tasks(&group);
        assert!(
            frozen.contains(&shim_pid) && frozen.len() >= 3,
            "expected shim, PID 1 and driver: {frozen:?}"
        );
    }

    async fn release(cluster: &DaemonCluster, capsule: &str) {
        cluster
            .client
            .post(format!("{capsule}/release"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        cluster.assert_capsules_released().await;
    }

    async fn restart_daemon(fault: NodeFault) {
        // The Broker authenticates an unknown POST route locally before rejecting it.
        // This exercises both the resident network namespace and token, without an upstream.
        const PROBE: &str = r#"
set -eu
probe_broker() {
    IFS= read -r token < /run/karyon/capsule.token || [ -n "$token" ]
    reply=$(/usr/bin/curl --silent --show-error --max-time 3 --noproxy '*' \
        -H "Authorization: Bearer $token" -X POST http://198.18.0.1/restart-test)
    case "$reply" in *unsupported_route*) ;; *) printf '%s\n' "$reply" >&2; exit 93;; esac
}
probe_broker
"#;
        let mut cluster = DaemonCluster::new().await;
        write_image(
            &cluster.dir.path().join("image.tar"),
            &["/bin/sh", "/bin/sleep", "/usr/bin/curl"],
        );
        cluster.start_node("n1", &[]).await;
        let mut spec = CapsuleSpec::minimal_for_test(IMAGE);
        spec.agent.args = vec![
            "-c".into(),
            format!(
                r#"{PROBE}
if [ "$1" = after-expiry ]; then
    printf 'fresh\n'
    exit 0
fi
{RESTART_TURN}
probe_broker"#
            ),
            "restart-driver".into(),
        ];
        let acquired: AcquireApiResponse = cluster
            .client
            .post(format!("{}/v1/capsules", cluster.base))
            .json(&spec)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = &acquired.record.capsule_id;
        let capsule = format!("{}/v1/capsules/{id}", cluster.base);
        let log = format!("{capsule}/files?path=restart.log");
        let shim = DetachedShimClient::attach_existing(
            cluster
                .dir
                .path()
                .join("n1/node-runtime/shims")
                .join(&id.0)
                .join("shim.sock"),
            id,
            Some(acquired.record.epoch),
            None,
        )
        .await
        .unwrap();

        // The client's HTTP connection to Control stays open across the Node restart.
        let turn = cluster
            .client
            .post(format!("{capsule}/turns"))
            .json(&serde_json::json!({"prompt":"restart"}))
            .send();
        tokio::pin!(turn);
        tokio::select! {
            result = &mut turn => panic!("turn ended before the restart: {result:?}"),
            () = wait_for_started(&cluster, &log) => {}
        }
        assert!(shim.status().await.unwrap().active_turn_running);
        match fault {
            NodeFault::Sigkill => cluster.kill_node("n1"),
            NodeFault::Sigterm => cluster.terminate_node("n1").await,
            NodeFault::SigkillUntilLeaseExpires => {
                cluster.kill_node("n1");
                check_orphan_egress(id, shim.initial_status().pid);
                check_orphan_fenced(&cluster, id, shim.initial_status().pid).await;
                // Expiry revokes the original driver. Recover only the confirmed disk
                // branch and verify the old turn did not write its completion marker.
                cluster.start_node("n1", &[]).await;
                wait_for_started(&cluster, &log).await;
                let response = timeout(Duration::from_secs(8), turn)
                    .await
                    .expect("the original caller must learn that its turn outcome was lost")
                    .unwrap();
                let status = response.status();
                let body: serde_json::Value = response.json().await.unwrap();
                assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");
                assert_eq!(body["code"], "turn_outcome_unknown");
                assert_eq!(body["safeToRetry"], false);
                let replacement = DetachedShimClient::attach_existing(
                    shim.sock_path().to_owned(),
                    id,
                    Some(acquired.record.epoch),
                    None,
                )
                .await
                .unwrap();
                let current = replacement.initial_status();
                assert_ne!(current.shim_instance_id, shim.initial_status().shim_instance_id);
                assert_ne!(current.resident, shim.initial_status().resident);
                assert!(!current.active_turn_running);

                // A new request is allowed. Neither recovery nor this request may replay
                // the old prompt or append a second start marker.
                let fresh: TurnApiResponse = cluster
                    .client
                    .post(format!("{capsule}/turns"))
                    .json(&serde_json::json!({"prompt":"after-expiry"}))
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(fresh.output.as_deref(), Some("fresh"));
                let response = cluster.client.get(log).send().await.unwrap();
                assert_eq!(response.text().await.unwrap(), "started\n");
                release(&cluster, &capsule).await;
                return;
            }
        }
        check_orphan_egress(id, shim.initial_status().pid);
        cluster.start_node("n1", &[]).await;
        wait_for_started(&cluster, &log).await;
        let status = shim.status().await.unwrap();
        assert_eq!(
            status.shim_instance_id,
            shim.initial_status().shim_instance_id
        );
        assert_eq!(status.resident, shim.initial_status().resident);
        assert!(status.active_turn_running, "driver died on {fault:?}");
        cluster
            .client
            .put(format!("{capsule}/files?path=restart.resume"))
            .body("go")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let result = shim.wait_active_turn(Duration::from_secs(8)).await.unwrap();
        assert_eq!(result.exit_code, 0, "{result:?}");
        assert_eq!(result.response, "resumed");
        let response = timeout(Duration::from_secs(8), turn)
            .await
            .expect("Control must recover the original HTTP request")
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();
        assert!(
            status.is_success(),
            "turn recovery returned {status}: {body}"
        );
        let reply: TurnApiResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(reply.turn_seq, result.turn_seq);
        assert_eq!(reply.output.as_deref(), Some("resumed"));
        assert_eq!(
            completed_turns(&shim.read_events(0).await.unwrap()),
            [result.turn_seq]
        );
        let response = cluster.client.get(log).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "started\nfinished\n");
        release(&cluster, &capsule).await;
    }

    async fn exercise_capsule(fixture: &mut Fixture) {
        let mut spec = CapsuleSpec::minimal_for_test(IMAGE);
        spec.namespace = Namespace::new("default");
        // A fixed script consumes the service event or public prompt as a data argument.
        spec.agent.args = vec![
            "-c".into(),
            format!(
                r#"case "$1" in
                probe) {FINGERPRINT};;
                job) result=$({FINGERPRINT}) && printf '%s\n' "$result" >>job-runs;;
                write) printf 'driver output' >proof;;
                branch) printf '%s' "$KARYON_CAPSULE_ID" >branch-owner;;
                restart) {RESTART_TURN};;
                fail) exit 7;;
                long) {SLEEP_TREE};;
                *) exit 99;; esac"#
            ),
            "probe-driver".into(),
        ];
        let acquired = fixture.control.acquire_capsule(spec).await.unwrap().record;
        let id = acquired.capsule_id;
        let (old, expected) = fixture.fingerprint(&id).await;
        let _old_ns = fs::File::open(format!("/proc/{}/ns/pid", old.pid1_host)).unwrap();
        let first = fixture.turn(&id, "probe").await;
        assert_eq!(first.output.as_deref(), Some(expected.as_str()));
        fixture
            .check_workloads(&id, acquired.epoch, &expected, first.turn_seq)
            .await;
        let shim = fixture.node.capsule_shim(&id).await.unwrap();
        let cgroup = fixture.adapter.capsule_cgroup(&id).unwrap();
        check_pty(&shim, &expected, &cgroup, old.pid1_host).await;
        fixture.turn(&id, "write").await;
        let workspace = fixture
            .node
            .capsule_branch(&id)
            .await
            .unwrap()
            .workspace_dir;
        assert_eq!(fs::read(workspace.join("proof")).unwrap(), b"driver output");
        let failed = fixture.post_turn(&id, "fail").await;
        assert!(!failed.status().is_success());
        assert!(failed.text().await.unwrap().contains("code 7"));

        let client = shim.detached_client().unwrap();
        let baseline = BTreeSet::from([old.pid1_host, client.initial_status().pid]);
        let cancelled = async {
            timeout(Duration::from_secs(5), async {
                while group_tasks(&cgroup).len() < baseline.len() + 3 {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("public turn's shell and two children");
            assert!(shim.cancel_turn().await.unwrap());
        };
        let (response, ()) = tokio::join!(fixture.post_turn(&id, "long"), cancelled);
        assert!(!response.status().is_success());
        assert!(response.text().await.unwrap().contains("cancelled"));
        assert_eq!(group_tasks(&cgroup), baseline);
        let err = client
            .run_turn_with_options(
                SLEEP_TREE,
                None,
                vec![],
                Some(vec!["-c".into(), format!("exec >&- 2>&-; {SLEEP_TREE}")]),
                None,
                Default::default(),
                Some(Duration::from_millis(250)),
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out after 250ms"), "{err}");
        assert_eq!(group_tasks(&cgroup), baseline);

        let fork = fixture
            .control
            .fork_capsule(
                ForkKey::new(acquired.namespace.clone(), "resident-fork"),
                ForkRequestParams {
                    parent_id: id.clone(),
                    timeout_ms: 10_000,
                    label: None,
                },
            )
            .await
            .unwrap();
        assert!(fork.ready, "{fork:?}");
        assert!(!Path::new(&format!("/proc/{}", old.pid1_host)).exists());
        let mut namespaces = BTreeSet::from([old.pid_ns_inode]);
        let mut branches = Vec::new();
        for branch in [id, fork.child_id] {
            let workspace = fixture
                .node
                .capsule_branch(&branch)
                .await
                .unwrap()
                .workspace_dir;
            assert_eq!(fs::read(workspace.join("proof")).unwrap(), b"driver output");
            assert!(
                !workspace.join("branch-owner").exists(),
                "branches shared their post-fork writes"
            );
            fixture.turn(&branch, "branch").await;
            let (info, expected) = fixture.fingerprint(&branch).await;
            assert!(
                namespaces.insert(info.pid_ns_inode),
                "shared post-Fork PID namespace"
            );
            assert_eq!(
                fixture.turn(&branch, "probe").await.output.as_deref(),
                Some(expected.as_str())
            );
            let shim = fixture.node.capsule_shim(&branch).await.unwrap();
            check_pty(
                &shim,
                &expected,
                &fixture.adapter.capsule_cgroup(&branch).unwrap(),
                info.pid1_host,
            )
            .await;
            let events = shim.read_events_since_async(0).await.unwrap();
            assert!(!events.is_empty());
            let pinned = fs::File::open(format!("/proc/{}/ns/pid", info.pid1_host)).unwrap();
            branches.push((
                branch,
                shim.shim_instance_id().to_owned(),
                info,
                events,
                pinned,
            ));
        }
        let busy = branches[0].0.clone();
        let workspace = fixture.node.capsule_branch(&busy).await.unwrap().workspace_dir;
        let restart = async {
            while fs::read(workspace.join("restart.log")).as_deref().ok() != Some(b"started\n") {
                sleep(Duration::from_millis(10)).await;
            }
            fixture.node.stop_for_restart().await;
            fixture.node.recover_from_journal().await.unwrap();
            fs::write(workspace.join("restart.resume"), b"go").unwrap();
        };
        let (response, ()) = timeout(Duration::from_secs(15), async {
            tokio::join!(fixture.post_turn(&busy, "restart"), restart)
        })
        .await
        .expect("recover the resident Capsule while its driver waits for the resume file");
        let status = response.status();
        let body = response.text().await.unwrap();
        assert!(status.is_success(), "in-flight turn returned {status}: {body}");
        let resumed: TurnApiResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(resumed.output.as_deref(), Some("resumed"));
        assert_eq!(
            fs::read(workspace.join("restart.log")).unwrap(),
            b"started\nfinished\n",
            "the same driver must finish exactly once across a restart"
        );
        for (branch, instance, old_info, events, _pinned) in branches {
            let workspace = fixture
                .node
                .capsule_branch(&branch)
                .await
                .unwrap()
                .workspace_dir;
            assert_eq!(
                fs::read_to_string(workspace.join("branch-owner")).unwrap(),
                branch.0
            );
            let shim = fixture.node.capsule_shim(&branch).await.unwrap();
            assert_eq!(shim.shim_instance_id(), instance);
            let restored = shim.read_events_since_async(0).await.unwrap();
            assert!(
                restored.starts_with(&events),
                "ring history changed after reattach"
            );
            if branch == busy {
                assert_eq!(completed_turns(&restored[events.len()..]), [resumed.turn_seq]);
            }
            let (info, expected) = fixture.fingerprint(&branch).await;
            assert_eq!(info.pid1_host, old_info.pid1_host);
            assert_eq!(info.pid_ns_inode, old_info.pid_ns_inode);
            // Use the reattached shim's cached target before a turn supplies a new one.
            check_pty(
                &shim,
                &expected,
                &fixture.adapter.capsule_cgroup(&branch).unwrap(),
                info.pid1_host,
            )
            .await;
            assert_eq!(
                fixture.turn(&branch, "probe").await.output.as_deref(),
                Some(expected.as_str())
            );
            fixture
                .control
                .release_capsule(&branch, &acquired.namespace)
                .await
                .unwrap();
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Some(code) = karyon_substrate::maybe_run_capsule_init_from_cli_args() {
        std::process::exit(code);
    }
    #[cfg(unix)]
    {
        if let Some(code) = unix_suite::maybe_dispatch_helper_mode() {
            std::process::exit(code);
        }
        unix_suite::run_all();
    }
    #[cfg(not(unix))]
    {
        println!("shim_hot_upgrade_and_real_drivers skipped on non-Unix host.");
    }
}
