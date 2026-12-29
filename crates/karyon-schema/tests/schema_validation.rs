use karyon_schema::{
    AgentJobSpec, BudgetPoolId, BudgetPoolSpec, CapabilityGrant, CapsuleId, CapsuleSpec, Clock,
    Epoch, ExtraMountSpec, ForkKey, ForkRequestParams, GitGrantScope, GrantScope, IsolationClass,
    ManualTestClock, Namespace, PricingCatalog, ResourceLimits, TokenUsage, WireEnvelope,
    export_openapi_json, resolve_effective_env, validate_agent_job_spec, validate_capsule_spec,
    validate_fork_mounts,
};
use std::collections::BTreeMap;

#[test]
fn partial_resource_limits_inherit_defaults_alone_and_in_capsule_specs() {
    let expected = ResourceLimits {
        disk_quota_mb: 64,
        ..ResourceLimits::default()
    };
    let limits = serde_json::from_str::<ResourceLimits>(r#"{"diskQuotaMb": 64}"#).unwrap();
    assert_eq!(limits, expected);

    let spec = serde_json::from_str::<CapsuleSpec>(
        r#"{"image": "alpine:3.20", "resources": {"diskQuotaMb": 64}}"#,
    )
    .unwrap();
    assert_eq!(spec.resources, expected);
}

#[test]
fn rejects_forbidden_envs_from_any_source_and_enforces_controlled_path_prefix() {
    let mut spec = CapsuleSpec::minimal_for_test("rust:1.85");
    assert_eq!(spec.security.isolation, IsolationClass::LinuxNative);
    spec.env.insert(" ld_preload ".into(), "/tmp/x.so".into());
    assert!(validate_capsule_spec(&spec).is_err());

    let mut user_env = BTreeMap::new();
    user_env.insert("PATH".into(), "/tmp/hijack".into());
    assert!(resolve_effective_env(&BTreeMap::new(), &user_env, &BTreeMap::new()).is_err());

    let mut img_env = BTreeMap::new();
    img_env.insert("PATH".into(), "/usr/local/cargo/bin:/usr/bin".into());
    let merged = resolve_effective_env(&img_env, &BTreeMap::new(), &BTreeMap::new()).unwrap();
    assert_eq!(
        merged["PATH"],
        "/opt/karyon/drivers/bin:/plugins/bin:/usr/local/cargo/bin:/usr/bin"
    );

    // Image env containing forbidden variable must also be rejected
    let mut bad_img_env = BTreeMap::new();
    bad_img_env.insert("NODE_OPTIONS".into(), "--require /evil.js".into());
    assert!(resolve_effective_env(&bad_img_env, &BTreeMap::new(), &BTreeMap::new()).is_err());

    // Managed env containing forbidden variable must also be rejected
    let mut bad_managed = BTreeMap::new();
    bad_managed.insert("ifs".into(), "x".into());
    assert!(resolve_effective_env(&BTreeMap::new(), &BTreeMap::new(), &bad_managed).is_err());
}

#[test]
fn wire_envelope_uses_named_msgpack_and_openapi_exports_v1_routes() {
    let key = ForkKey::new(Namespace::new("team-a"), "req-001");
    let bytes = WireEnvelope::v1(key.clone()).encode_named().unwrap();
    // Named MessagePack must carry field names on the wire
    let raw_str = String::from_utf8_lossy(&bytes);
    assert!(raw_str.contains("protocol_version") || raw_str.contains("protocolVersion"));
    assert!(raw_str.contains("request_id") || raw_str.contains("requestId"));

    let decoded: WireEnvelope<ForkKey> = WireEnvelope::decode_named(&bytes).unwrap();
    assert_eq!(decoded.protocol_version, 1);
    assert_eq!(decoded.payload, key);

    let openapi = export_openapi_json();
    assert!(openapi.contains("\"/v1/capsules\""));
    assert!(openapi.contains("\"/v1/capsules/{id}/fork\""));
    assert!(
        PricingCatalog::default_catalog()
            .estimate_usd("claude-sonnet-5-5", &TokenUsage::new(10_000, 0, 2_000))
            > 0.0
    );
}

#[test]
fn fork_key_namespace_isolation_and_canonical_digest() {
    let key_a = ForkKey::new(Namespace::new("team-a"), "req-1");
    let key_b = ForkKey::new(Namespace::new("team-b"), "req-1");
    assert_ne!(key_a, key_b);
    assert_ne!(key_a.canonical_key(), key_b.canonical_key());

    let p1 = ForkRequestParams {
        parent_id: CapsuleId::new("cap_parent"),
        timeout_ms: 5_000,
        label: Some("branch-1".into()),
    };
    let p2 = ForkRequestParams {
        parent_id: CapsuleId::new("cap_parent"),
        timeout_ms: 5_000,
        label: Some("branch-1".into()),
    };
    let p3 = ForkRequestParams {
        parent_id: CapsuleId::new("cap_parent"),
        timeout_ms: 10_000,
        label: Some("branch-1".into()),
    };
    assert_eq!(p1.canonical_digest(), p2.canonical_digest());
    assert_ne!(p1.canonical_digest(), p3.canonical_digest());
}

#[test]
fn readonly_external_mounts_are_fork_eligible_but_any_writable_mount_rejects_fork() {
    let mut spec = CapsuleSpec::minimal_for_test("alpine:3.20");
    spec.mounts.push(ExtraMountSpec {
        host_path: "/srv/data/models".into(),
        volume_name: None,
        guest_path: "/mnt/models".into(),
        read_only: true,
        forkable_hint: false,
    });
    assert!(validate_capsule_spec(&spec).is_ok());
    assert!(validate_fork_mounts(&spec).is_ok());

    // Even if forkable_hint is true, ANY writable external mount MUST reject Fork in v0.1!
    spec.mounts.push(ExtraMountSpec {
        host_path: "/srv/data/shared-rw".into(),
        volume_name: None,
        guest_path: "/mnt/shared-rw".into(),
        read_only: false,
        forkable_hint: true,
    });
    assert!(validate_fork_mounts(&spec).is_err());
}

#[test]
fn agent_job_protected_test_paths_serialize_as_camel_case_and_block_traversal() {
    let job = AgentJobSpec {
        verify_command: vec!["cargo".into(), "test".into()],
        protected_test_paths: vec!["tests".into(), "Cargo.toml".into()],
    };
    let json = serde_json::to_string(&job).unwrap();
    assert!(json.contains("\"protectedTestPaths\""));
    assert!(validate_agent_job_spec(&job).is_ok());

    let bad_abs = AgentJobSpec {
        verify_command: vec!["cargo".into(), "test".into()],
        protected_test_paths: vec!["/etc/passwd".into()],
    };
    assert!(validate_agent_job_spec(&bad_abs).is_err());

    let bad_dotdot = AgentJobSpec {
        verify_command: vec!["cargo".into(), "test".into()],
        protected_test_paths: vec!["tests/../../outside".into()],
    };
    assert!(validate_agent_job_spec(&bad_dotdot).is_err());
}

#[test]
fn budget_pool_git_grant_and_manual_clock_round_trip() {
    let pool = BudgetPoolSpec {
        pool_id: BudgetPoolId::new("pool_1"),
        namespace: Namespace::new("default"),
        max_cost_micro_usd: 5_000_000,
        pricing_version: PricingCatalog::default_catalog().version.clone(),
    };
    let grant = CapabilityGrant {
        grant_id: "gr_1".into(),
        capsule_id: CapsuleId::new("cap_1"),
        namespace: Namespace::new("default"),
        capability_id: "git-push".into(),
        scope: GrantScope::Git(GitGrantScope {
            repo: "org/svc".into(),
            ref_patterns: vec!["refs/heads/fix/*".into()],
            allow_force: false,
            allow_delete: false,
        }),
        epoch: Epoch(1),
        created_at_ms: 1_000,
        expires_at_ms: Some(10_000),
        revoked: false,
    };
    assert!(!grant.inherited_on_fork());
    let encoded = WireEnvelope::v1((pool.clone(), grant.clone())).encode_named().unwrap();
    let decoded: WireEnvelope<(BudgetPoolSpec, CapabilityGrant)> =
        WireEnvelope::decode_named(&encoded).unwrap();
    assert_eq!(decoded.payload.0.pool_id, pool.pool_id);
    assert_eq!(decoded.payload.1.grant_id, grant.grant_id);

    let clock = ManualTestClock::new(1_700_000_000_000);
    assert_eq!(clock.now_ms(), 1_700_000_000_000);
    clock.advance_ms(250);
    assert_eq!(clock.now_ms(), 1_700_000_000_250);
}

#[test]
fn recovery_openapi_describes_admin_declaration_and_tenant_snapshot_download() {
    let doc: serde_json::Value = serde_json::from_str(&export_openapi_json()).unwrap();
    for (path, method) in [
        ("/v1/nodes/{id}/recovery", "get"),
        ("/v1/nodes/{id}/disk-loss", "post"),
        ("/v1/capsules/{id}/recovery", "get"),
        ("/v1/capsules/{id}/snapshots", "post"),
        ("/v1/snapshots/{id}", "get"),
        ("/v1/snapshots/upload", "post"),
        ("/v1/jobs/{id}/retry", "post"),
        ("/v1/jobs/{id}/archive/snapshot", "get"),
    ] {
        assert!(doc["paths"][path][method]["responses"]["200"].is_object(), "{method} {path}");
    }
    let declaration = &doc["paths"]["/v1/nodes/{id}/disk-loss"]["post"];
    let request = &declaration["requestBody"]["content"]["application/json"]["schema"];
    let def = doc.pointer(request["$ref"].as_str().unwrap().strip_prefix('#').unwrap()).unwrap();
    for name in ["reason", "expectedEpoch"] {
        assert!(def["required"].as_array().unwrap().iter().any(|f| f == name));
    }
    let receipt = &doc["paths"]["/v1/snapshots/{id}"]["get"]["responses"]["200"];
    assert!(receipt["content"]["application/gzip"].is_object());
    assert!(receipt["headers"]["X-Karyon-Sha256"].is_object());
}
