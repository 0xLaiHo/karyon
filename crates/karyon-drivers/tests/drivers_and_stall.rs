use karyon_drivers::{
    AcpJsonlDriver, AgentDriver, BranchContext, DeclarativeDriver, DriverBootstrapCtx, DriverError,
    DriverManager, QuiesceFaultMode, StallDetector,
};
use karyon_schema::{CapsuleId, Epoch, KaryonAgentEvent};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else {
            std::fs::copy(&p, &target).expect("copy file");
        }
    }
}

#[test]
fn driver_manager_loads_five_builtins_supports_custom_toml_and_detects_stalls() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let custom_dir = tmp.path().join("custom");
    std::fs::create_dir_all(&custom_dir).expect("mkdir custom");
    std::fs::write(
        custom_dir.join("goose.toml"),
        r#"
name = "goose"
binary = "goose"
turn_args = ["run", "--text", "{{prompt}}"]
"#,
    )
    .expect("write goose.toml");

    let mut mgr =
        DriverManager::new(tmp.path().join("bins"), Some(custom_dir)).expect("create manager");
    for name in [
        "claude-code",
        "codex",
        "opencode",
        "exec",
        "acp-jsonl",
        "goose",
    ] {
        assert!(mgr.resolve_driver(name).is_ok(), "missing driver {name}");
    }

    // Dynamic runtime TOML registration persists and resolves cleanly
    let registered = mgr
        .register_manifest_toml(
            r#"
name = "aider-custom"
binary = "aider"
turn_args = ["--message", "{{prompt}}"]
supports_session_fork = true
session_format_version = "aider.v1"
"#,
        )
        .expect("register custom toml");
    assert_eq!(registered.name, "aider-custom");
    assert!(mgr.resolve_driver("aider-custom").is_ok());

    // StallDetector: sliding window 8, 4 identical tool errors -> stall on 4th
    let mut stall = StallDetector::default();
    for _ in 0..3 {
        assert!(!stall.observe_tool_error("bash", "cargo test", "error[E0425]"));
    }
    assert!(stall.observe_tool_error("bash", "cargo test", "error[E0425]"));

    // Progress pushes older identical errors out of the 8-item sliding window
    stall.reset();
    for _ in 0..3 {
        assert!(!stall.observe_tool_error("bash", "cargo test", "error[E0425]"));
    }
    for _ in 0..6 {
        stall.observe_tool_success();
    }
    assert!(
        !stall.observe_tool_error("bash", "cargo test", "error[E0425]"),
        "older errors aged out of 8-step window"
    );

    // 3 consecutive identical turn outputs trigger stall; differing turn resets counter
    assert!(!stall.observe_turn_output("same output"));
    assert!(!stall.observe_turn_output("same output"));
    assert!(stall.observe_turn_output("same output"));
    assert!(!stall.observe_turn_output("different output"));
    assert!(!stall.observe_turn_output("different output"));
    assert!(stall.observe_turn_output("different output"));
}

#[test]
fn offline_driver_installer_verifies_sha256_and_swaps_atomically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = DriverManager::new(tmp.path().join("bins"), None).expect("mgr");

    let src_bin = tmp.path().join("claude-fake-bin");
    let payload = b"#!/bin/sh\necho claude-v2\n";
    std::fs::write(&src_bin, payload).expect("write src");
    let expected_sha = hex::encode(Sha256::digest(payload));

    // Wrong SHA-256 rejected BEFORE publishing anything to drivers_root
    let bad = mgr.install_driver(
        "claude-code",
        &src_bin,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
    );
    assert!(matches!(bad, Err(DriverError::ChecksumMismatch { .. })));
    assert!(mgr.installer().installed_binary_path("claude-code").is_none());

    // Valid SHA-256 installs atomically & becomes resolved binary path
    let installed = mgr
        .install_driver("claude-code", &src_bin, Some(&expected_sha))
        .expect("install ok");
    assert_eq!(installed.sha256, expected_sha);
    assert_eq!(installed.size_bytes, payload.len() as u64);
    assert!(installed.binary_path.is_file());

    let manifest = mgr.resolve_driver("claude-code").expect("resolve");
    assert_eq!(
        mgr.resolved_binary_for(manifest),
        installed.binary_path.to_string_lossy()
    );
}

#[tokio::test]
async fn declarative_and_acp_drivers_verify_checkpoint_timeout_recovery_and_branch_resume() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let custom_dir = tmp.path().join("custom");
    std::fs::create_dir_all(&custom_dir).expect("mkdir");
    // Custom manifest without supports_session_fork -> MUST explicitly reject Fork!
    std::fs::write(
        custom_dir.join("goose.toml"),
        r#"
name = "goose"
binary = "goose"
turn_args = ["run", "--text", "{{prompt}}"]
"#,
    )
    .expect("write goose");

    let mgr = DriverManager::new(tmp.path().join("bins"), Some(custom_dir)).expect("mgr");

    // 1. Unsupported session-fork driver (`goose`) MUST reject `quiesce_for_fork` explicitly
    let goose_ctx = DriverBootstrapCtx {
        capsule_id: CapsuleId::new("cap_goose"),
        epoch: Epoch(1),
        workspace_dir: tmp.path().join("goose_ws"),
        home_dir: tmp.path().join("goose_home"),
    };
    let goose = mgr
        .instantiate_driver("goose", goose_ctx)
        .expect("instantiate goose");
    assert!(matches!(
        goose.quiesce_for_fork(Duration::from_secs(1)).await,
        Err(DriverError::SessionForkUnsupported { .. })
    ));

    // 2. Sessionless driver (`exec`) explicitly marks `sessionless: true`
    let exec_ctx = DriverBootstrapCtx {
        capsule_id: CapsuleId::new("cap_exec"),
        epoch: Epoch(1),
        workspace_dir: tmp.path().join("exec_ws"),
        home_dir: tmp.path().join("exec_home"),
    };
    let exec_drv = mgr
        .instantiate_driver("exec", exec_ctx.clone())
        .expect("instantiate exec");
    let exec_ckpt = exec_drv
        .quiesce_for_fork(Duration::from_secs(1))
        .await
        .expect("exec quiesce");
    assert!(exec_ckpt.sessionless);

    // 3. Every session-capable built-in manifest (`claude-code`, `codex`, `opencode`) passes:
    //    turn -> timeout abort + parent recovery -> clean checkpoint -> independent parent/child resume!
    for name in ["claude-code", "codex", "opencode"] {
        let manifest = mgr.resolve_driver(name).expect("resolve").clone();
        let parent_ws = tmp.path().join(format!("{name}_parent_ws"));
        let parent_home = tmp.path().join(format!("{name}_parent_home"));
        let parent_ctx = DriverBootstrapCtx {
            capsule_id: CapsuleId::new(format!("cap_{name}_parent")),
            epoch: Epoch(1),
            workspace_dir: parent_ws.clone(),
            home_dir: parent_home.clone(),
        };

        let drv = DeclarativeDriver::new(
            manifest.clone(),
            mgr.resolved_binary_for(&manifest),
            parent_ctx.clone(),
        )
        .expect("create declarative");
        let cmd = drv.build_turn_command("fix bug", Some("s1"), Some("gpt-5"), &parent_ctx);
        assert!(cmd.args.iter().any(|a| a == "fix bug"));
        assert!(cmd.args.iter().any(|a| a == "s1"));
        assert!(cmd.args.iter().any(|a| a == "gpt-5"));

        // Run initial turn
        let t1 = drv
            .run_turn("turn 1", Some(("work.txt", b"base-v1")))
            .await
            .expect("turn 1");
        assert_eq!(t1.turn_seq, 1);

        // Inject timeout -> quiesce_for_fork MUST time out cleanly, then parent recovers intact!
        drv.set_fault_mode(QuiesceFaultMode::HangMs(250)).await;
        assert!(matches!(
            drv.quiesce_for_fork(Duration::from_millis(40)).await,
            Err(DriverError::QuiesceTimeout { .. })
        ));
        let recovered = drv.abort_and_recover_parent().await.expect("recover parent");
        assert_eq!(recovered.turn_seq, 1);
        assert_eq!(recovered.driver_name, name);
        assert_eq!(recovered.driver_version, manifest.driver_version);
        assert_eq!(recovered.binary_version, manifest.binary_version);
        assert_eq!(
            recovered.session_format_version,
            manifest.session_format_version
        );

        // Clean quiesce_for_fork succeeds with all 3 version fields recorded
        let cut = drv
            .quiesce_for_fork(Duration::from_secs(1))
            .await
            .expect("clean quiesce");
        assert!(!cut.sessionless);
        assert_eq!(cut.turn_seq, 1);

        // Clone sealed home/workspace into child branch and resume BOTH independently
        let child_ws = tmp.path().join(format!("{name}_child_ws"));
        let child_home = tmp.path().join(format!("{name}_child_home"));
        copy_dir_recursive(&parent_ws, &child_ws);
        copy_dir_recursive(&parent_home, &child_home);

        let parent_resumed = drv
            .resume(
                &cut,
                &BranchContext {
                    capsule_id: parent_ctx.capsule_id.clone(),
                    epoch: Epoch(1),
                    workspace_dir: parent_ws.clone(),
                    home_dir: parent_home.clone(),
                },
            )
            .await
            .expect("resume parent");

        let child_ctx = DriverBootstrapCtx {
            capsule_id: CapsuleId::new(format!("cap_{name}_child")),
            epoch: Epoch(1),
            workspace_dir: child_ws.clone(),
            home_dir: child_home.clone(),
        };
        let child_drv = DeclarativeDriver::new(
            manifest.clone(),
            mgr.resolved_binary_for(&manifest),
            child_ctx.clone(),
        )
        .expect("create child drv");
        let child_resumed = child_drv
            .resume(
                &cut,
                &BranchContext {
                    capsule_id: child_ctx.capsule_id.clone(),
                    epoch: Epoch(1),
                    workspace_dir: child_ws,
                    home_dir: child_home,
                },
            )
            .await
            .expect("resume child");

        assert_ne!(
            parent_resumed.session_id, child_resumed.session_id,
            "{name}: parent and child MUST resume with distinct session IDs"
        );
        assert_eq!(parent_resumed.turn_seq, 1);
        assert_eq!(child_resumed.turn_seq, 1);

        // Advance parent and child independently
        let pt2 = drv
            .run_turn("parent turn 2", Some(("work.txt", b"parent-v2")))
            .await
            .expect("parent t2");
        let ct2 = child_drv
            .run_turn("child turn 2", Some(("work.txt", b"child-v2")))
            .await
            .expect("child t2");
        assert_eq!(pt2.turn_seq, 2);
        assert_eq!(ct2.turn_seq, 2);
        assert_ne!(pt2.workspace_digest, ct2.workspace_digest);
    }

    // 4. Built-in `acp-jsonl` driver: JSONL parsing + checkpoint + timeout recovery + branch resume
    let acp_p_ws = tmp.path().join("acp_p_ws");
    let acp_p_home = tmp.path().join("acp_p_home");
    let acp_parent = AcpJsonlDriver::new(
        DriverBootstrapCtx {
            capsule_id: CapsuleId::new("cap_acp_parent"),
            epoch: Epoch(1),
            workspace_dir: acp_p_ws.clone(),
            home_dir: acp_p_home.clone(),
        },
        "karyon-acp",
    )
    .expect("acp parent");

    let parsed = acp_parent.parse_output_line(
        r#"{"type":"tool_error","tool":"bash","command":"cargo test","error":"E0425"}"#,
    );
    assert_eq!(
        parsed,
        vec![KaryonAgentEvent::ToolError {
            tool: "bash".into(),
            command: "cargo test".into(),
            error_fingerprint: "E0425".into(),
        }]
    );

    acp_parent
        .run_turn("acp turn 1", Some(("main.rs", b"fn main() {}\n")))
        .await
        .expect("acp t1");
    acp_parent.set_fault_mode(QuiesceFaultMode::SaveError).await;
    assert!(matches!(
        acp_parent.quiesce_for_fork(Duration::from_secs(1)).await,
        Err(DriverError::CheckpointSaveFailed(_))
    ));
    acp_parent
        .abort_and_recover_parent()
        .await
        .expect("acp recover");
    let acp_cut = acp_parent
        .quiesce_for_fork(Duration::from_secs(1))
        .await
        .expect("acp cut");

    let acp_c_ws = tmp.path().join("acp_c_ws");
    let acp_c_home = tmp.path().join("acp_c_home");
    copy_dir_recursive(&acp_p_ws, &acp_c_ws);
    copy_dir_recursive(&acp_p_home, &acp_c_home);

    let acp_child = AcpJsonlDriver::new(
        DriverBootstrapCtx {
            capsule_id: CapsuleId::new("cap_acp_child"),
            epoch: Epoch(1),
            workspace_dir: acp_c_ws.clone(),
            home_dir: acp_c_home.clone(),
        },
        "karyon-acp",
    )
    .expect("acp child");
    let p_sess = acp_parent
        .resume(
            &acp_cut,
            &BranchContext {
                capsule_id: CapsuleId::new("cap_acp_parent"),
                epoch: Epoch(1),
                workspace_dir: acp_p_ws,
                home_dir: acp_p_home,
            },
        )
        .await
        .expect("acp parent resume");
    let c_sess = acp_child
        .resume(
            &acp_cut,
            &BranchContext {
                capsule_id: CapsuleId::new("cap_acp_child"),
                epoch: Epoch(1),
                workspace_dir: acp_c_ws,
                home_dir: acp_c_home,
            },
        )
        .await
        .expect("acp child resume");
    assert_ne!(p_sess.session_id, c_sess.session_id);
}
