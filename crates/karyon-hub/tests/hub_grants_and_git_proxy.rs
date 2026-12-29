use karyon_hub::{
    CapsuleHubServer, GitObjectFormat, GitOperationStatus, GitRemoteConfig, GitRemoteFault,
    GitSmartHttpGuard, GrantManager, HubError, InMemoryLayerMounter, McpJsonRpcRequest,
    encode_receive_pack_request, run_git_ls_remote,
};
use karyon_schema::{
    ApprovalStatus, CapabilityGrant, CapabilityPolicy, CapsuleId, Epoch, GitGrantScope, GrantScope,
    Namespace, OperationId,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

const ZERO_SHA1: &str = "0000000000000000000000000000000000000000";

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Karyon Test")
        .env("GIT_AUTHOR_EMAIL", "test@karyon.local")
        .env("GIT_COMMITTER_NAME", "Karyon Test")
        .env("GIT_COMMITTER_EMAIL", "test@karyon.local")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Builds a genuine Git PACK stream containing all objects reachable from `new_oids`
/// (excluding ancestors of `exclude_oid` if non-zero) using host `git rev-list` + `git pack-objects`.
fn build_packfile_multi(worktree: &Path, exclude_oid: &str, new_oids: &[&str]) -> Vec<u8> {
    let mut rev_args: Vec<String> = vec!["rev-list".into(), "--objects".into()];
    for oid in new_oids {
        rev_args.push((*oid).to_owned());
    }
    if exclude_oid != ZERO_SHA1 {
        rev_args.push(format!("^{exclude_oid}"));
    }
    let rev_out = Command::new("git")
        .current_dir(worktree)
        .args(&rev_args)
        .output()
        .expect("git rev-list");
    assert!(
        rev_out.status.success(),
        "git rev-list failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );

    let mut pack_child = Command::new("git")
        .current_dir(worktree)
        .args(["pack-objects", "--stdout", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pack-objects");
    if let Some(mut stdin) = pack_child.stdin.take() {
        stdin.write_all(&rev_out.stdout).expect("write rev-list");
    }
    let pack_out = pack_child.wait_with_output().expect("wait pack-objects");
    assert!(
        pack_out.status.success(),
        "git pack-objects failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    pack_out.stdout
}

fn build_packfile(worktree: &Path, old_oid: &str, new_oid: &str) -> Vec<u8> {
    build_packfile_multi(worktree, old_oid, &[new_oid])
}

struct GitScenario {
    _tmp: tempfile::TempDir,
    db_path: PathBuf,
    bare_repo: PathBuf,
    worktree: PathBuf,
    grants: Arc<GrantManager>,
    guard: GitSmartHttpGuard,
    namespace: Namespace,
    parent_id: CapsuleId,
    child_id: CapsuleId,
    base_oid: String,
    now_ms: i64,
}

impl GitScenario {
    fn with_disposable_remote() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bare_repo = tmp.path().join("remote.git");
        let worktree = tmp.path().join("worktree");
        let db_path = tmp.path().join("git_guard.sqlite");

        std::fs::create_dir_all(&bare_repo).expect("mkdir bare");
        std::fs::create_dir_all(&worktree).expect("mkdir wt");

        git_cmd(&bare_repo, &["init", "--bare", "--initial-branch=main"]);
        git_cmd(&worktree, &["init", "--initial-branch=main"]);
        std::fs::write(worktree.join("README.md"), "initial\n").expect("write readme");
        git_cmd(&worktree, &["add", "README.md"]);
        git_cmd(&worktree, &["commit", "-m", "initial commit"]);
        let base_oid = git_cmd(&worktree, &["rev-parse", "HEAD"]);
        git_cmd(
            &worktree,
            &["remote", "add", "origin", &bare_repo.to_string_lossy()],
        );
        // Seed remote branches: main, fix/a, fix/b, fix/force-ok, fix/del-ok
        for br in ["main", "fix/a", "fix/b", "fix/force-ok", "fix/del-ok"] {
            git_cmd(
                &worktree,
                &["push", "origin", &format!("HEAD:refs/heads/{br}")],
            );
        }

        let grants = Arc::new(GrantManager::new());
        let ns = Namespace::new("team-git");
        let parent_id = CapsuleId::new("cap_parent");
        let child_id = CapsuleId::new("cap_child");
        grants.register_capsule(parent_id.clone(), ns.clone(), Epoch(1));
        grants.register_capsule(child_id.clone(), ns.clone(), Epoch(1));

        let guard = GitSmartHttpGuard::open(&db_path, grants.clone()).expect("open guard");
        guard.register_remote(GitRemoteConfig {
            canonical_repo: "org/svc".to_owned(),
            bare_repo_path: bare_repo.clone(),
            object_format: GitObjectFormat::Sha1,
            host_auth_secret: Some("ghp_host_only_git_secret_999".to_owned()),
        });

        Self {
            _tmp: tmp,
            db_path,
            bare_repo,
            worktree,
            grants,
            guard,
            namespace: ns,
            parent_id,
            child_id,
            base_oid,
            now_ms: 1_700_000_000_000,
        }
    }

    fn restart_guard(&mut self) {
        self.guard =
            GitSmartHttpGuard::open(&self.db_path, self.grants.clone()).expect("reopen guard");
        self.guard.register_remote(GitRemoteConfig {
            canonical_repo: "org/svc".to_owned(),
            bare_repo_path: self.bare_repo.clone(),
            object_format: GitObjectFormat::Sha1,
            host_auth_secret: Some("ghp_host_only_git_secret_999".to_owned()),
        });
    }

    fn commit_on_parent(&self, parent_oid: &str, filename: &str, content: &str, msg: &str) -> String {
        git_cmd(&self.worktree, &["checkout", "--detach", parent_oid]);
        std::fs::write(self.worktree.join(filename), content).expect("write file");
        git_cmd(&self.worktree, &["add", filename]);
        git_cmd(&self.worktree, &["commit", "-m", msg]);
        git_cmd(&self.worktree, &["rev-parse", "HEAD"])
    }

    fn remote_oid(&self, full_ref: &str) -> Option<String> {
        run_git_ls_remote(&self.bare_repo)
            .expect("ls-remote")
            .get(full_ref)
            .cloned()
    }

    fn approve_capsule(
        &self,
        capsule_id: &CapsuleId,
        repo: &str,
        ref_pattern: &str,
        allow_force: bool,
        allow_delete: bool,
    ) -> CapabilityGrant {
        let req = self
            .grants
            .request_approval(
                capsule_id.clone(),
                self.namespace.clone(),
                "git.push",
                GrantScope::Git(GitGrantScope {
                    repo: repo.to_owned(),
                    ref_patterns: vec![ref_pattern.to_owned()],
                    allow_force,
                    allow_delete,
                }),
                self.now_ms,
            )
            .expect("request approval");
        self.grants
            .approve_request(&req.approval_id, None, self.now_ms)
            .expect("approve request")
    }
}

#[test]
fn scoped_git_operations_and_unknown_outcomes_are_reconciled() {
    let mut h = GitScenario::with_disposable_remote();
    let parent_grant = h.approve_capsule(&h.parent_id, "org/svc", "refs/heads/fix/*", false, false);
    assert!(!parent_grant.inherited_on_fork());

    // 1. Reusable parent grant allows multiple fast-forward pushes within refs/heads/fix/*
    let c_fix_a_1 = h.commit_on_parent(&h.base_oid, "a.txt", "fix a 1\n", "fix a 1");
    let pack_a1 = build_packfile(&h.worktree, &h.base_oid, &c_fix_a_1);
    let body_a1 = encode_receive_pack_request(&[(&h.base_oid, &c_fix_a_1, "refs/heads/fix/a")], &pack_a1);
    let res_a1 = h
        .guard
        .handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-a1"),
            &body_a1,
            h.now_ms,
        )
        .expect("ff fix/a allowed");
    assert_eq!(res_a1.operation.status, GitOperationStatus::Succeeded);
    assert_eq!(h.remote_oid("refs/heads/fix/a").as_deref(), Some(c_fix_a_1.as_str()));
    assert!(!String::from_utf8_lossy(&res_a1.raw_reply_pkt).contains("ghp_host_only_git_secret_999"));

    let c_fix_b_1 = h.commit_on_parent(&h.base_oid, "b.txt", "fix b 1\n", "fix b 1");
    let pack_b1 = build_packfile(&h.worktree, &h.base_oid, &c_fix_b_1);
    let body_b1 = encode_receive_pack_request(&[(&h.base_oid, &c_fix_b_1, "refs/heads/fix/b")], &pack_b1);
    let res_b1 = h
        .guard
        .handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-b1"),
            &body_b1,
            h.now_ms,
        )
        .expect("reusable grant allows ff fix/b");
    assert_eq!(res_b1.operation.status, GitOperationStatus::Succeeded);
    assert_eq!(h.remote_oid("refs/heads/fix/b").as_deref(), Some(c_fix_b_1.as_str()));
    let dispatches_after_two = h.guard.total_remote_dispatches();
    assert_eq!(dispatches_after_two, 2);

    // 2. Non-fast-forward update on fix/a (diverged commit from base_oid, NOT c_fix_a_1) MUST be
    //    classified via host `git merge-base --is-ancestor` and REJECTED (allow_force=false)!
    let c_diverged = h.commit_on_parent(&h.base_oid, "div.txt", "diverged\n", "diverged commit");
    let pack_div = build_packfile(&h.worktree, &h.base_oid, &c_diverged);
    let body_non_ff =
        encode_receive_pack_request(&[(&c_fix_a_1, &c_diverged, "refs/heads/fix/a")], &pack_div);
    let non_ff_err = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-non-ff"),
        &body_non_ff,
        h.now_ms,
    );
    assert!(matches!(non_ff_err, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);
    assert_eq!(h.remote_oid("refs/heads/fix/a").as_deref(), Some(c_fix_a_1.as_str()));

    // 3. Delete pkt-line (all-zero new_oid) MUST be rejected when allow_delete=false
    let body_del = encode_receive_pack_request(&[(&c_fix_a_1, ZERO_SHA1, "refs/heads/fix/a")], &[]);
    let del_err = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-del-denied"),
        &body_del,
        h.now_ms,
    );
    assert!(matches!(del_err, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);

    // 4. Out-of-scope ref (refs/heads/main) MUST be rejected
    let c_main = h.commit_on_parent(&h.base_oid, "main.txt", "main edit\n", "main edit");
    let pack_main = build_packfile(&h.worktree, &h.base_oid, &c_main);
    let body_main = encode_receive_pack_request(&[(&h.base_oid, &c_main, "refs/heads/main")], &pack_main);
    let main_err = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-main-denied"),
        &body_main,
        h.now_ms,
    );
    assert!(matches!(main_err, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);

    // 5. Mixed-scope multi-ref push (1 allowed fix/a + 1 forbidden main) MUST deny the ENTIRE push!
    let c_fix_a_2 = h.commit_on_parent(&c_fix_a_1, "a2.txt", "fix a 2\n", "fix a 2");
    let pack_mixed = build_packfile_multi(&h.worktree, &h.base_oid, &[&c_fix_a_2, &c_main]);
    let body_mixed = encode_receive_pack_request(
        &[
            (&c_fix_a_1, &c_fix_a_2, "refs/heads/fix/a"),
            (&h.base_oid, &c_main, "refs/heads/main"),
        ],
        &pack_mixed,
    );
    let mixed_err = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-mixed-denied"),
        &body_mixed,
        h.now_ms,
    );
    assert!(matches!(mixed_err, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);
    assert_eq!(h.remote_oid("refs/heads/fix/a").as_deref(), Some(c_fix_a_1.as_str()));

    // 6. Wrong repository MUST be rejected
    let wrong_repo = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/other-repo",
        &OperationId::new("op-wrong-repo"),
        &body_a1,
        h.now_ms,
    );
    assert!(matches!(wrong_repo, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);

    // 7. Child Capsule attempting push using parent's grant MUST be rejected (non-inherited on Fork!)
    let pack_a2 = build_packfile(&h.worktree, &c_fix_a_1, &c_fix_a_2);
    let body_a2 = encode_receive_pack_request(&[(&c_fix_a_1, &c_fix_a_2, "refs/heads/fix/a")], &pack_a2);
    let child_err = h.guard.handle_receive_pack(
        &h.child_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-child-denied"),
        &body_a2,
        h.now_ms,
    );
    assert!(matches!(child_err, Err(HubError::Forbidden(_))));
    assert_eq!(h.guard.total_remote_dispatches(), dispatches_after_two);

    // 8. Independent allow_force vs allow_delete checks:
    //    8a) Force-only grant (allow_force=true, allow_delete=false) allows non-FF but REJECTS delete!
    let cap_force = CapsuleId::new("cap_force_only");
    h.grants.register_capsule(cap_force.clone(), h.namespace.clone(), Epoch(1));
    h.approve_capsule(&cap_force, "org/svc", "refs/heads/fix/force-ok", true, false);
    // Seed fix/force-ok to c_fix_a_1 first, then force-push c_diverged
    let f_seed_pack = build_packfile(&h.worktree, &h.base_oid, &c_fix_a_1);
    let f_seed_body =
        encode_receive_pack_request(&[(&h.base_oid, &c_fix_a_1, "refs/heads/fix/force-ok")], &f_seed_pack);
    h.guard
        .handle_receive_pack(
            &cap_force,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-force-seed"),
            &f_seed_body,
            h.now_ms,
        )
        .expect("seed force-ok");
    let f_nonff_body =
        encode_receive_pack_request(&[(&c_fix_a_1, &c_diverged, "refs/heads/fix/force-ok")], &pack_div);
    h.guard
        .handle_receive_pack(
            &cap_force,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-force-ok"),
            &f_nonff_body,
            h.now_ms,
        )
        .expect("force-only allows non-FF");
    assert_eq!(
        h.remote_oid("refs/heads/fix/force-ok").as_deref(),
        Some(c_diverged.as_str())
    );
    let f_del_body =
        encode_receive_pack_request(&[(&c_diverged, ZERO_SHA1, "refs/heads/fix/force-ok")], &[]);
    assert!(matches!(
        h.guard.handle_receive_pack(
            &cap_force,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-force-del-denied"),
            &f_del_body,
            h.now_ms,
        ),
        Err(HubError::Forbidden(_))
    ));

    //    8b) Delete-only grant (allow_force=false, allow_delete=true) REJECTS non-FF but allows delete!
    let cap_del = CapsuleId::new("cap_del_only");
    h.grants.register_capsule(cap_del.clone(), h.namespace.clone(), Epoch(1));
    h.approve_capsule(&cap_del, "org/svc", "refs/heads/fix/del-ok", false, true);
    let d_seed_body =
        encode_receive_pack_request(&[(&h.base_oid, &c_fix_a_1, "refs/heads/fix/del-ok")], &f_seed_pack);
    h.guard
        .handle_receive_pack(
            &cap_del,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-del-seed"),
            &d_seed_body,
            h.now_ms,
        )
        .expect("seed del-ok");
    let d_nonff_body =
        encode_receive_pack_request(&[(&c_fix_a_1, &c_diverged, "refs/heads/fix/del-ok")], &pack_div);
    assert!(matches!(
        h.guard.handle_receive_pack(
            &cap_del,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-del-force-denied"),
            &d_nonff_body,
            h.now_ms,
        ),
        Err(HubError::Forbidden(_))
    ));
    let d_del_body =
        encode_receive_pack_request(&[(&c_fix_a_1, ZERO_SHA1, "refs/heads/fix/del-ok")], &[]);
    h.guard
        .handle_receive_pack(
            &cap_del,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-del-ok"),
            &d_del_body,
            h.now_ms,
        )
        .expect("delete-only allows delete");
    assert_eq!(h.remote_oid("refs/heads/fix/del-ok"), None);

    // 9. Dropped remote reply AFTER apply -> persists Unknown across restart, pauses retries
    //    (same & new op_id) AND pauses higher-Epoch takeover, then reconciles via git ls-remote!
    h.guard.set_next_fault(GitRemoteFault::DropReplyAfterApply);
    let drop_op = OperationId::new("op-drop-after-apply");
    let drop_res = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &drop_op,
        &body_a2,
        h.now_ms,
    );
    assert!(matches!(drop_res, Err(HubError::RemoteOutcomeUnknown { .. })));
    let op_rec_before = h
        .guard
        .get_operation(&h.namespace, &drop_op)
        .expect("get op")
        .expect("op exists");
    assert_eq!(op_rec_before.status, GitOperationStatus::Unknown);
    assert_eq!(op_rec_before.dispatch_count, 1);

    // Restart GitSmartHttpGuard from SQLite WAL FULL
    h.restart_guard();
    assert!(
        h.guard
            .is_retry_paused_for_ref("org/svc", "refs/heads/fix/a")
            .expect("paused check")
    );
    let dispatches_after_restart = h.guard.total_remote_dispatches();
    assert_eq!(dispatches_after_restart, 0);

    // Retry with SAME op_id -> paused, 0 dispatches
    assert!(matches!(
        h.guard.handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &drop_op,
            &body_a2,
            h.now_ms,
        ),
        Err(HubError::RetryPausedUnknown { .. })
    ));
    // Retry with BRAND-NEW op_id -> STILL paused, 0 dispatches!
    assert!(matches!(
        h.guard.handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-new-retry-id"),
            &body_a2,
            h.now_ms,
        ),
        Err(HubError::RetryPausedUnknown { .. })
    ));
    // Takeover by another Capsule at HIGHER Epoch(99) -> STILL paused (ADR-0008), 0 dispatches!
    let takeover_cap = CapsuleId::new("cap_takeover_hi_epoch");
    h.grants
        .register_capsule(takeover_cap.clone(), h.namespace.clone(), Epoch(99));
    h.approve_capsule(&takeover_cap, "org/svc", "refs/heads/fix/*", true, true);
    assert!(matches!(
        h.guard.handle_receive_pack(
            &takeover_cap,
            &h.namespace,
            Epoch(99),
            "org/svc",
            &OperationId::new("op-takeover-attempt"),
            &body_a2,
            h.now_ms,
        ),
        Err(HubError::RetryPausedUnknown { .. })
    ));
    assert_eq!(h.guard.total_remote_dispatches(), 0);

    // Host-side git ls-remote reconciliation observes `new_oid` -> ReconciledConfirmed!
    let reconciled = h
        .guard
        .reconcile_operation(&h.namespace, &drop_op, h.now_ms + 1_000)
        .expect("reconcile");
    assert_eq!(reconciled.status, GitOperationStatus::ReconciledConfirmed);
    assert_eq!(reconciled.dispatch_count, 1);
    assert_eq!(
        reconciled.refs[0].observed_oid.as_deref(),
        Some(c_fix_a_2.as_str())
    );
    assert!(
        !h.guard
            .is_retry_paused_for_ref("org/svc", "refs/heads/fix/a")
            .expect("unpaused after confirmed")
    );

    // 10. Inconclusive reconciliation (DropReplyBeforeApply: remote still shows old_oid):
    //     ADR-0008 §3: seeing old_oid alone CANNOT exclude an in-flight push -> MUST RETAIN
    //     Unknown, expose observed_oid, and KEEP automatic retry & takeover PAUSED!
    let c_fix_b_2 = h.commit_on_parent(&c_fix_b_1, "b2.txt", "fix b 2\n", "fix b 2");
    let pack_b2 = build_packfile(&h.worktree, &c_fix_b_1, &c_fix_b_2);
    let body_b2 = encode_receive_pack_request(&[(&c_fix_b_1, &c_fix_b_2, "refs/heads/fix/b")], &pack_b2);

    h.guard.set_next_fault(GitRemoteFault::DropReplyBeforeApply);
    let inconc_op = OperationId::new("op-inconclusive-b");
    assert!(matches!(
        h.guard.handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &inconc_op,
            &body_b2,
            h.now_ms,
        ),
        Err(HubError::RemoteOutcomeUnknown { .. })
    ));
    assert_eq!(h.guard.total_remote_dispatches(), 1);

    let rec_inconc = h
        .guard
        .reconcile_operation(&h.namespace, &inconc_op, h.now_ms + 2_000)
        .expect("reconcile inconclusive");
    assert_eq!(rec_inconc.status, GitOperationStatus::Unknown);
    assert_eq!(
        rec_inconc.refs[0].observed_oid.as_deref(),
        Some(c_fix_b_1.as_str()),
        "operator must see observed old_oid"
    );
    assert!(
        h.guard
            .is_retry_paused_for_ref("org/svc", "refs/heads/fix/b")
            .expect("still paused")
    );
    // Automatic retry AND higher-Epoch takeover MUST remain blocked with 0 additional dispatches!
    assert!(matches!(
        h.guard.handle_receive_pack(
            &h.parent_id,
            &h.namespace,
            Epoch(1),
            "org/svc",
            &OperationId::new("op-b-retry-after-inconc"),
            &body_b2,
            h.now_ms + 3_000,
        ),
        Err(HubError::RetryPausedUnknown { .. })
    ));
    assert!(matches!(
        h.guard.handle_receive_pack(
            &takeover_cap,
            &h.namespace,
            Epoch(99),
            "org/svc",
            &OperationId::new("op-b-takeover-after-inconc"),
            &body_b2,
            h.now_ms + 3_000,
        ),
        Err(HubError::RetryPausedUnknown { .. })
    ));
    assert_eq!(h.guard.total_remote_dispatches(), 1);
}

#[test]
fn parked_approval_cancelled_on_capsule_release_and_revoke_races_dispatch() {
    // Review Focus #4: Releasing/expiring a Capsule while an ApprovalRequest is parked MUST
    // cancel the pending request and reject any late human click from minting an active grant.
    let grants = GrantManager::new();
    let ns = Namespace::new("team-approval");
    let cap = CapsuleId::new("cap_ephemeral");
    grants.register_capsule(cap.clone(), ns.clone(), Epoch(1));

    let pending = grants
        .request_approval(
            cap.clone(),
            ns.clone(),
            "git.push",
            GrantScope::Git(GitGrantScope {
                repo: "org/svc".into(),
                ref_patterns: vec!["refs/heads/fix/*".into()],
                allow_force: false,
                allow_delete: false,
            }),
            1_000,
        )
        .expect("park approval");
    assert_eq!(pending.status, ApprovalStatus::Pending);
    assert_eq!(grants.list_pending_approvals(Some(&ns)).len(), 1);

    // Release Capsule BEFORE human clicks Approve
    let cancelled_ids = grants.revoke_all_for_capsule(&cap);
    assert_eq!(cancelled_ids, vec![pending.approval_id.clone()]);
    assert_eq!(
        grants.get_approval(&pending.approval_id).expect("exists").status,
        ApprovalStatus::Cancelled
    );
    assert!(grants.list_pending_approvals(Some(&ns)).is_empty());

    // Late human click MUST fail and MUST NOT mint an active grant!
    let late_click = grants.approve_request(&pending.approval_id, None, 2_000);
    assert!(matches!(
        late_click,
        Err(HubError::ApprovalNotPending {
            status: ApprovalStatus::Cancelled,
            ..
        })
    ));
    assert!(grants.list_active_for_capsule(&cap, 2_000).is_empty());
    assert!(!grants.has_active_grant(&cap, &ns, "git.push", 2_000));

    // Revoke racing dispatch: concurrent revoke_grant vs handle_receive_pack never leaves a
    // revoked grant able to admit subsequent pushes.
    let h = GitScenario::with_disposable_remote();
    let grant = h.approve_capsule(&h.parent_id, "org/svc", "refs/heads/fix/*", false, false);
    let c1 = h.commit_on_parent(&h.base_oid, "r1.txt", "race 1\n", "race 1");
    let pack1 = build_packfile(&h.worktree, &h.base_oid, &c1);
    let body1 = encode_receive_pack_request(&[(&h.base_oid, &c1, "refs/heads/fix/a")], &pack1);

    let guard_ref = &h.guard;
    let grants_ref = &h.grants;
    let grant_id = grant.grant_id.clone();
    let parent_id = h.parent_id.clone();
    let ns_ref = h.namespace.clone();
    let now = h.now_ms;

    let (race_res, revoked) = std::thread::scope(|s| {
        let t_rev = s.spawn(|| grants_ref.revoke_grant(&grant_id));
        let t_push = s.spawn(|| {
            guard_ref.handle_receive_pack(
                &parent_id,
                &ns_ref,
                Epoch(1),
                "org/svc",
                &OperationId::new("op-race"),
                &body1,
                now,
            )
        });
        (t_push.join().expect("push join"), t_rev.join().expect("rev join"))
    });
    assert!(revoked);
    match race_res {
        Ok(r) => assert_eq!(r.operation.status, GitOperationStatus::Succeeded),
        Err(HubError::Forbidden(_)) => assert_eq!(h.guard.total_remote_dispatches(), 0),
        other => panic!("unexpected revoke-vs-dispatch race outcome: {other:?}"),
    }

    // Any push AFTER revocation MUST be deterministically Forbidden
    let c2 = h.commit_on_parent(&h.base_oid, "r2.txt", "race 2\n", "race 2");
    let pack2 = build_packfile(&h.worktree, &h.base_oid, &c2);
    let body2 = encode_receive_pack_request(&[(&h.base_oid, &c2, "refs/heads/fix/b")], &pack2);
    let after_rev = h.guard.handle_receive_pack(
        &h.parent_id,
        &h.namespace,
        Epoch(1),
        "org/svc",
        &OperationId::new("op-after-rev"),
        &body2,
        h.now_ms + 1,
    );
    assert!(matches!(after_rev, Err(HubError::Forbidden(_))));
}

#[cfg(unix)]
#[tokio::test]
async fn dual_protocol_uds_hub_serves_mcp_jsonrpc_http_hotmount_and_git_smart_http() {
    use karyon_hub::send_uds_http_request;

    let h = GitScenario::with_disposable_remote();
    let mounter = Arc::new(InMemoryLayerMounter::default());
    let guard = Arc::new(
        GitSmartHttpGuard::open(&h._tmp.path().join("uds_git.sqlite"), h.grants.clone())
            .expect("open uds git guard"),
    );
    guard.register_remote(GitRemoteConfig {
        canonical_repo: "org/svc".to_owned(),
        bare_repo_path: h.bare_repo.clone(),
        object_format: GitObjectFormat::Sha1,
        host_auth_secret: Some("ghp_uds_secret".to_owned()),
    });

    let server = CapsuleHubServer::with_components(
        h._tmp.path().join("hub_sockets"),
        h.grants.clone(),
        mounter.clone(),
        Some(guard.clone()),
    )
    .expect("create hub server");

    let policy = CapabilityPolicy {
        pre_mounted: vec!["core-utils".to_owned()],
        on_demand: vec!["ro-ripgrep".to_owned()],
        approval_required: vec!["git.push".to_owned()],
    };
    let sock_path = server
        .stage_capsule_hub_with_policy(
            h.parent_id.clone(),
            h.namespace.clone(),
            Epoch(1),
            true,
            policy,
        )
        .await
        .expect("stage hub");

    // 1. Local HTTP GET /v1/capabilities over hub.sock
    let (status, _, body) =
        send_uds_http_request(&sock_path, "GET", "/v1/capabilities", &[], &[])
            .await
            .expect("get caps");
    assert_eq!(status, 200);
    let caps_json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(caps_json["capsuleId"], "cap_parent");

    // 2. Local HTTP POST /v1/plugins/activate for on-demand read-only layer -> <1ms hot-mount callback
    let act_body = serde_json::to_vec(&serde_json::json!({ "capabilityId": "ro-ripgrep" }))
        .expect("ser");
    let (status2, _, body2) = send_uds_http_request(
        &sock_path,
        "POST",
        "/v1/plugins/activate",
        &[("Content-Type", "application/json")],
        &act_body,
    )
    .await
    .expect("activate ro");
    assert_eq!(status2, 200);
    let act_resp: serde_json::Value = serde_json::from_slice(&body2).expect("json");
    assert_eq!(act_resp["status"], "MOUNTED");
    assert_eq!(act_resp["mountPath"], "/opt/karyon/caps/ro-ripgrep");
    assert!(mounter.is_mounted(&h.parent_id, "ro-ripgrep"));

    // 3. Native MCP JSON-RPC 2.0 over the exact same hub.sock (initialize + tools/call activate git.push)
    let init_resp = server
        .call_uds_mcp(
            &h.parent_id,
            &McpJsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: serde_json::json!(1),
                method: "initialize".into(),
                params: serde_json::json!({}),
            },
        )
        .await
        .expect("mcp init");
    assert!(init_resp.error.is_none());
    assert_eq!(init_resp.result.expect("res")["capsuleId"], "cap_parent");

    let park_resp = server
        .call_uds_mcp(
            &h.parent_id,
            &McpJsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: serde_json::json!(2),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "karyon.capabilities.activate",
                    "arguments": {
                        "capabilityId": "git.push",
                        "scope": {
                            "kind": "git",
                            "repo": "org/svc",
                            "refPatterns": ["refs/heads/fix/*"],
                            "allowForce": false,
                            "allowDelete": false
                        }
                    }
                }),
            },
        )
        .await
        .expect("mcp activate git.push");
    assert!(park_resp.error.is_none());
    let park_val = park_resp.result.expect("park result");
    assert_eq!(park_val["status"], "PENDING_APPROVAL");
    let approval_id = park_val["approvalId"].as_str().expect("approvalId").to_owned();

    // Approve the parked request -> legacy M1 UDS probe AND Git Smart-HTTP over hub.sock both succeed!
    server
        .grants()
        .approve_request(&approval_id, None, h.now_ms)
        .expect("approve");

    let probe = server
        .probe_uds_grant(&h.parent_id, "git.push")
        .await
        .expect("legacy probe");
    assert_eq!(probe.status, 200);
    assert!(probe.allowed);

    // Git Smart-HTTP info/refs + receive-pack over hub.sock
    let (info_status, _, info_body) = send_uds_http_request(
        &sock_path,
        "GET",
        "/v1/git/org/svc/info/refs?service=git-receive-pack",
        &[],
        &[],
    )
    .await
    .expect("info/refs");
    assert_eq!(info_status, 200);
    assert!(String::from_utf8_lossy(&info_body).contains("# service=git-receive-pack"));

    let c_uds = h.commit_on_parent(&h.base_oid, "uds.txt", "via hub.sock\n", "via hub.sock");
    let pack_uds = build_packfile(&h.worktree, &h.base_oid, &c_uds);
    let body_uds = encode_receive_pack_request(&[(&h.base_oid, &c_uds, "refs/heads/fix/a")], &pack_uds);
    let (push_status, _, push_reply) = send_uds_http_request(
        &sock_path,
        "POST",
        "/v1/git/org/svc/git-receive-pack",
        &[("X-Karyon-Operation-Id", "op-uds-push-1")],
        &body_uds,
    )
    .await
    .expect("uds git push");
    assert_eq!(push_status, 200);
    assert!(String::from_utf8_lossy(&push_reply).contains("unpack ok"));
    assert_eq!(h.remote_oid("refs/heads/fix/a").as_deref(), Some(c_uds.as_str()));

    server.release_capsule_hub(&h.parent_id).await;
}
