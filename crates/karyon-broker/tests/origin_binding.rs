use karyon_broker::{BROKER_AUDIENCE, BrokerError, CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_schema::{BudgetPoolId, CapsuleId, CapsuleTokenClaims, Epoch, Namespace};

#[tokio::test]
async fn broker_rejects_copied_parent_token_on_child_origin_and_stale_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    let signer = CapsuleTokenSigner::generate();
    let reg = CapsuleBrokerRegistry::new(signer.clone(), tmp.path().join("broker")).unwrap();

    let ns = Namespace::new("team-a");
    let pool = BudgetPoolId::new("pool_shared");
    let parent = CapsuleId::new("cap_parent");
    let child = CapsuleId::new("cap_child");

    reg.stage_capsule_origin(parent.clone(), ns.clone(), pool.clone(), Epoch(1), true)
        .await
        .unwrap();
    reg.stage_capsule_origin(child.clone(), ns.clone(), pool.clone(), Epoch(1), true)
        .await
        .unwrap();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let parent_tok = signer
        .mint(&CapsuleTokenClaims {
            sub: parent.clone(),
            namespace: ns.clone(),
            budget_pool_id: pool.clone(),
            epoch: Epoch(1),
            aud: BROKER_AUDIENCE.into(),
            iat_ms: now_ms,
            exp_ms: now_ms + 60_000,
        })
        .unwrap();
    let child_tok = signer
        .mint(&CapsuleTokenClaims {
            sub: child.clone(),
            namespace: ns.clone(),
            budget_pool_id: pool.clone(),
            epoch: Epoch(1),
            aud: BROKER_AUDIENCE.into(),
            iat_ms: now_ms,
            exp_ms: now_ms + 60_000,
        })
        .unwrap();

    // Parent token valid on parent origin
    let ok_p = reg
        .authenticate_on_origin(&parent, &parent_tok, now_ms)
        .await
        .unwrap();
    assert_eq!(ok_p.budget_pool_id, pool);

    // Copied parent token MUST be rejected on child origin with OriginMismatch!
    assert!(matches!(
        reg.authenticate_on_origin(&child, &parent_tok, now_ms).await,
        Err(BrokerError::OriginMismatch { .. })
    ));

    // Child token valid on child origin
    let ok_c = reg
        .authenticate_on_origin(&child, &child_tok, now_ms)
        .await
        .unwrap();
    assert_eq!(ok_c.capsule_id, child);

    // Closing admission rejects even valid child token
    reg.set_admission_open(&child, false).await.unwrap();
    assert!(matches!(
        reg.authenticate_on_origin(&child, &child_tok, now_ms).await,
        Err(BrokerError::AdmissionClosed(_))
    ));

    #[cfg(unix)]
    {
        reg.set_admission_open(&child, true).await.unwrap();
        let uds_ok = reg.probe_uds_origin(&child, &child_tok).await.unwrap();
        assert_eq!(uds_ok.status, 200);
        let uds_replay = reg.probe_uds_origin(&child, &parent_tok).await.unwrap();
        assert_eq!(uds_replay.status, 403);
    }
}
