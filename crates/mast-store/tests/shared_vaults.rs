mod common;

use mast_core::*;
use mast_store::*;

#[tokio::test]
async fn shared_vault_members_pq_keys_approvers_and_per_user_bundles() {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    let alice = common::user("alice");
    let bob = common::user("bob");
    let carol = common::user("carol");
    store.create_user(&alice).await.unwrap();
    store.create_user(&bob).await.unwrap();
    store.create_user(&carol).await.unwrap();

    // Creating a vault automatically registers the owner in vault_members.
    let mut team = common::vault(&alice.id, "engineering");
    team.unmatched_host_policy = UnmatchedHostPolicy::Passthrough;
    store.create_vault(&team).await.unwrap();

    let alice_membership = store
        .get_vault_member(&team.id, &alice.id)
        .await
        .unwrap()
        .expect("owner auto-inserted in vault_members");
    assert_eq!(alice_membership.role, VaultMemberRole::Owner);

    // Cannot remove or demote the last owner.
    assert!(matches!(
        store.remove_vault_member(&team.id, &alice.id).await,
        Err(MastError::Conflict(_))
    ));
    assert!(matches!(
        store
            .upsert_vault_member(&VaultMember {
                vault_id: team.id.clone(),
                user_id: alice.id.clone(),
                role: VaultMemberRole::Editor,
                added_by_user_id: Some(alice.id.clone()),
                created_at: common::T0,
                updated_at: common::T0 + 1,
            })
            .await,
        Err(MastError::Conflict(_))
    ));

    // Add Bob as Editor and Carol as Member.
    store
        .upsert_vault_member(&VaultMember {
            vault_id: team.id.clone(),
            user_id: bob.id.clone(),
            role: VaultMemberRole::Editor,
            added_by_user_id: Some(alice.id.clone()),
            created_at: common::T0,
            updated_at: common::T0,
        })
        .await
        .unwrap();
    store
        .upsert_vault_member(&VaultMember {
            vault_id: team.id.clone(),
            user_id: carol.id.clone(),
            role: VaultMemberRole::Member,
            added_by_user_id: Some(alice.id.clone()),
            created_at: common::T0,
            updated_at: common::T0,
        })
        .await
        .unwrap();

    let mut approvers = store.list_vault_approvers(&team.id).await.unwrap();
    approvers.sort();
    let mut expected = vec![alice.id.clone(), bob.id.clone()];
    expected.sort();
    assert_eq!(approvers, expected);

    let bob_vaults = store.list_vaults_for_member(&bob.id).await.unwrap();
    assert_eq!(bob_vaults.len(), 1);
    assert_eq!(bob_vaults[0].0.id, team.id);
    assert_eq!(
        bob_vaults[0].0.unmatched_host_policy,
        UnmatchedHostPolicy::Passthrough
    );
    assert_eq!(bob_vaults[0].1, VaultMemberRole::Editor);

    // Per-user PQ keypair round-trip.
    let pq = UserPqKey {
        user_id: bob.id.clone(),
        key_version: 1,
        suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
        public_key: "mast-pq1-pub-example".into(),
        kdf_params_json: "{}".into(),
        encrypted_secret_key: vec![1, 2, 3, 4],
        created_at: common::T0,
        updated_at: common::T0,
    };
    store.upsert_user_pq_key(&pq).await.unwrap();
    assert_eq!(
        store
            .get_user_pq_key(&bob.id)
            .await
            .unwrap()
            .unwrap()
            .public_key,
        "mast-pq1-pub-example"
    );

    // Multi-approver JIT decision: Bob (Editor) sees and decides an ApprovalRequest on Alice's shared vault;
    // Carol (Member) cannot decide it; second decision returns None (atomic first-decider-wins).
    let svc = common::service(&team.id, "dns");
    store.create_service(&svc).await.unwrap();
    let agent = common::agent(&carol.id, "carol-agent");
    store.create_agent(&agent).await.unwrap();
    let grant = common::grant(&agent.id, &svc.id, &alice.id);
    store.create_grant(&grant).await.unwrap();
    let req = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: grant.id.clone(),
        agent_id: agent.id.clone(),
        service_id: svc.id.clone(),
        approver_user_id: alice.id.clone(),
        capability: "create_dns_record".into(),
        call_hash: vec![7; 64],
        sanitized_args_json: "{}".into(),
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: common::T0 + 60_000,
        created_at: common::T0,
    };
    store
        .create_approval_request(&req, svc.upstream_url.as_deref())
        .await
        .unwrap();

    // Carol (member) does not see it in approver inbox and cannot decide it.
    assert!(
        store
            .list_approval_requests_for_approver(&carol.id, Some(ApprovalStatus::Pending))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .decide_approval_request(
                &req.id,
                &carol.id,
                ApprovalStatus::Approved,
                Some(DecisionScope::Once),
                common::T0 + 100
            )
            .await
            .unwrap()
            .is_none()
    );

    // Bob (editor) sees it and wins the atomic decision; Alice's subsequent attempt gets None.
    assert_eq!(
        store
            .list_approval_requests_for_approver(&bob.id, Some(ApprovalStatus::Pending))
            .await
            .unwrap()
            .len(),
        1
    );
    let decided = store
        .decide_approval_request(
            &req.id,
            &bob.id,
            ApprovalStatus::Approved,
            Some(DecisionScope::Once),
            common::T0 + 200,
        )
        .await
        .unwrap()
        .expect("editor must be able to decide shared vault approval");
    assert_eq!(decided.decided_by_user_id.as_ref(), Some(&bob.id));
    assert!(
        store
            .decide_approval_request(
                &req.id,
                &alice.id,
                ApprovalStatus::Denied,
                None,
                common::T0 + 300
            )
            .await
            .unwrap()
            .is_none()
    );

    // Per-user scoped Bundle slugs: Alice and Bob can both create a bundle named `ops`.
    let b1 = Bundle {
        id: BundleId::new(),
        owner_user_id: alice.id.clone(),
        slug: "ops".into(),
        display_name: "Alice Ops".into(),
        description: String::new(),
        created_at: common::T0,
        updated_at: common::T0,
    };
    let b2 = Bundle {
        id: BundleId::new(),
        owner_user_id: bob.id.clone(),
        slug: "ops".into(),
        display_name: "Bob Ops".into(),
        description: String::new(),
        created_at: common::T0,
        updated_at: common::T0,
    };
    store.create_bundle(&b1, &[]).await.unwrap();
    store.create_bundle(&b2, &[]).await.unwrap();
    assert_eq!(
        store
            .get_bundle_by_owner_slug(&alice.id, "ops")
            .await
            .unwrap()
            .unwrap()
            .id,
        b1.id
    );
    assert_eq!(
        store
            .get_bundle_by_owner_slug(&bob.id, "ops")
            .await
            .unwrap()
            .unwrap()
            .id,
        b2.id
    );
    assert!(matches!(
        store.get_bundle_by_slug("ops").await,
        Err(MastError::Conflict(_))
    ));
}
