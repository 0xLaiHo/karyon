use karyon_hub::CapsuleHubRegistry;
use karyon_schema::{
    CapabilityGrant, CapsuleId, Epoch, GitGrantScope, GrantScope, Namespace,
};

#[tokio::test]
async fn restricted_grants_stay_bound_to_parent_and_end_on_release() {
    let tmp = tempfile::tempdir().unwrap();
    let hub = CapsuleHubRegistry::new(tmp.path().join("hub")).unwrap();
    let ns = Namespace::new("team-a");
    let parent = CapsuleId::new("cap_parent");
    let child = CapsuleId::new("cap_child");

    hub.stage_capsule_hub(parent.clone(), ns.clone(), Epoch(1), true)
        .await
        .unwrap();
    hub.stage_capsule_hub(child.clone(), ns.clone(), Epoch(1), true)
        .await
        .unwrap();

    hub.issue_grant(CapabilityGrant {
        grant_id: "g1".into(),
        capsule_id: parent.clone(),
        namespace: ns.clone(),
        capability_id: "git-push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/svc".into(),
            ref_patterns: vec!["refs/heads/fix/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: Epoch(1),
        created_at_ms: 1_000,
        expires_at_ms: None,
        revoked: false,
    });

    assert!(
        hub.check_capability_on_origin(&parent, "git-push", 2_000)
            .await
            .unwrap()
    );
    assert!(
        !hub.check_capability_on_origin(&child, "git-push", 2_000)
            .await
            .unwrap()
    );

    #[cfg(unix)]
    {
        let p_res = hub.probe_uds_grant(&parent, "git-push").await.unwrap();
        assert!(p_res.allowed);
        let c_res = hub.probe_uds_grant(&child, "git-push").await.unwrap();
        assert!(!c_res.allowed);
    }

    // Release parent revokes its grants
    hub.release_capsule_hub(&parent).await;
    assert!(!hub.grants().has_active_grant(&parent, &ns, "git-push", 2_000));
}
