mod common;

use common::*;
use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

#[tokio::test]
async fn users_round_trip() {
    let s = store().await;
    assert_eq!(s.count_users().await.unwrap(), 0);
    let mut alice = user("alice");
    alice.role = UserRole::Admin;
    alice.email = Some("alice@example.com".to_string());
    s.create_user(&alice).await.unwrap();
    s.create_user(&user("bob")).await.unwrap();

    assert_eq!(s.count_users().await.unwrap(), 2);
    let got = s.get_user_by_id(&alice.id).await.unwrap().unwrap();
    assert_eq!(got.username, "alice");
    assert_eq!(got.role, UserRole::Admin);
    assert_eq!(got.email.as_deref(), Some("alice@example.com"));
    assert_eq!(
        s.get_user_by_username("bob")
            .await
            .unwrap()
            .unwrap()
            .username,
        "bob"
    );
    assert!(s.get_user_by_username("carol").await.unwrap().is_none());
    let names: Vec<_> = s
        .list_users()
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names, ["alice", "bob"]);
}

#[tokio::test]
async fn passkeys_round_trip_and_delete_is_owner_scoped() {
    let s = store().await;
    let alice = user("alice");
    let bob = user("bob");
    s.create_user(&alice).await.unwrap();
    s.create_user(&bob).await.unwrap();
    let pk = UserPasskey {
        id: PasskeyId::new(),
        user_id: alice.id.clone(),
        label: "laptop".to_string(),
        credential_id: vec![1, 2, 3, 4],
        cose_alg: -7,
        passkey_json: r#"{"counter":0}"#.to_string(),
        last_used_at: None,
        created_at: T0,
    };
    s.create_passkey(&pk).await.unwrap();
    assert!(matches!(
        s.create_passkey(&UserPasskey {
            id: PasskeyId::new(),
            ..pk.clone()
        })
        .await,
        Err(MastError::Conflict(_))
    ));

    let got = s
        .get_passkey_by_credential_id(&[1, 2, 3, 4])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.id, pk.id);
    assert_eq!(got.cose_alg, -7);

    s.update_passkey_usage(&pk.id, r#"{"counter":5}"#, T0 + 1)
        .await
        .unwrap();
    let list = s.list_passkeys_for_user(&alice.id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].passkey_json, r#"{"counter":5}"#);
    assert_eq!(list[0].last_used_at, Some(T0 + 1));
    assert!(matches!(
        s.update_passkey_usage(&PasskeyId::new(), "{}", T0).await,
        Err(MastError::NotFound(_))
    ));

    assert!(!s.delete_passkey(&bob.id, &pk.id, T0).await.unwrap());
    assert!(s.delete_passkey(&alice.id, &pk.id, T0).await.unwrap());
    assert!(
        s.list_passkeys_for_user(&alice.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn sessions_round_trip_and_expire() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    let live = UserSession {
        id: SessionId::new(),
        user_id: alice.id.clone(),
        token_hash: vec![7; 64],
        step_up_at: None,
        step_up_method: None,
        expires_at: T0 + 1000,
        created_at: T0,
    };
    let stale = UserSession {
        id: SessionId::new(),
        token_hash: vec![8; 64],
        expires_at: T0 - 1,
        ..live.clone()
    };
    s.create_session(&live).await.unwrap();
    s.create_session(&stale).await.unwrap();

    assert!(s.get_session_by_hash(&[8; 64], T0).await.unwrap().is_none());
    s.update_session_step_up(&live.id, T0 + 5, "password")
        .await
        .unwrap();
    let got = s.get_session_by_hash(&[7; 64], T0).await.unwrap().unwrap();
    assert_eq!(got.step_up_at, Some(T0 + 5));
    assert!(
        s.get_session_by_hash(&[7; 64], T0 + 1000)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(s.delete_expired_sessions(T0).await.unwrap(), 1);
    assert!(s.delete_session_by_hash(&[7; 64]).await.unwrap());
    assert!(!s.delete_session_by_hash(&[7; 64]).await.unwrap());
}

#[tokio::test]
async fn vaults_and_wrappers_round_trip() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    let mut v = vault(&alice.id, "personal");
    s.create_vault(&v).await.unwrap();
    let mut locked = vault(&alice.id, "high");
    locked.lock_policy = VaultLockPolicy::RamLocked;
    locked.auto_lock_seconds = Some(900);
    s.create_vault(&locked).await.unwrap();
    assert!(matches!(
        s.create_vault(&vault(&alice.id, "personal")).await,
        Err(MastError::Conflict(_))
    ));

    assert_eq!(
        s.get_vault_by_owner_slug(&alice.id, "high")
            .await
            .unwrap()
            .unwrap()
            .auto_lock_seconds,
        Some(900)
    );
    let auto: Vec<_> = s
        .list_all_auto_unlock_vaults()
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.id)
        .collect();
    assert_eq!(auto, [v.id.clone()]);
    assert_eq!(s.list_vaults_for_user(&alice.id).await.unwrap().len(), 2);

    v.display_name = "Personal".to_string();
    v.updated_at = T0 + 1;
    s.update_vault(&v).await.unwrap();
    let got = s.get_vault_by_id(&v.id).await.unwrap().unwrap();
    assert_eq!(got.display_name, "Personal");
    assert!(matches!(
        s.update_vault(&vault(&alice.id, "ghost")).await,
        Err(MastError::NotFound(_))
    ));

    for (kind, suite, kek) in [
        (
            WrapperKind::HostSealed,
            CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
            1,
        ),
        (
            WrapperKind::PqRecovery,
            CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
            2,
        ),
    ] {
        s.add_vault_key_wrapper(&VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: v.id.clone(),
            user_id: None,
            wrapper_kind: kind,
            suite_id: suite,
            kek_version: kek,
            kdf_params_json: None,
            wrapped_vk: vec![9; 72],
            created_at: T0,
        })
        .await
        .unwrap();
    }
    let wrappers = s.list_vault_key_wrappers(&v.id).await.unwrap();
    assert_eq!(wrappers.len(), 2);
    assert_eq!(wrappers[0].wrapper_kind, WrapperKind::PqRecovery);
    assert_eq!(
        wrappers[0].suite_id,
        CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1
    );

    assert!(s.delete_vault(&locked.id).await.unwrap());
    assert!(s.get_vault_by_id(&locked.id).await.unwrap().is_none());
}

#[tokio::test]
async fn find_unique_vault_by_slug_fails_closed_when_ambiguous() {
    let s = store().await;
    let alice = user("alice");
    let bob = user("bob");
    s.create_user(&alice).await.unwrap();
    s.create_user(&bob).await.unwrap();
    let av = vault(&alice.id, "work");
    s.create_vault(&av).await.unwrap();

    assert!(s.find_unique_vault_by_slug("nope").await.unwrap().is_none());
    assert_eq!(
        s.find_unique_vault_by_slug("work")
            .await
            .unwrap()
            .unwrap()
            .id,
        av.id
    );

    s.create_vault(&vault(&bob.id, "work")).await.unwrap();
    let err = s.find_unique_vault_by_slug("work").await.unwrap_err();
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
    // Owner-qualified lookup still resolves each user's vault.
    assert_eq!(
        s.get_vault_by_owner_slug(&alice.id, "work")
            .await
            .unwrap()
            .unwrap()
            .id,
        av.id
    );
}

#[tokio::test]
async fn services_round_trip() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    let v = vault(&alice.id, "personal");
    s.create_vault(&v).await.unwrap();
    let mut svc = service(&v.id, "cloudflare");
    s.create_service(&svc).await.unwrap();
    let mut gh = service(&v.id, "github");
    gh.mcp_transport = None;
    gh.auth_mode = AuthMode::StaticBearer;
    s.create_service(&gh).await.unwrap();
    assert!(matches!(
        s.create_service(&service(&v.id, "github")).await,
        Err(MastError::Conflict(_))
    ));

    assert_eq!(s.count_services_for_vault(&v.id).await.unwrap(), 2);
    let got = s
        .get_service_by_vault_slug(&v.id, "github")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.mcp_transport, None);
    assert_eq!(got.auth_mode, AuthMode::StaticBearer);

    svc.enabled = false;
    svc.audit_redaction_mode = AuditRedactionMode::KeysOnly;
    svc.config_json = r#"{"timeout_ms":5000}"#.to_string();
    svc.discovered_tools_json = Some("ignored by update_service".to_string());
    s.update_service(&svc).await.unwrap();
    let stored = s.get_service_by_id(&svc.id).await.unwrap().unwrap();
    s.update_service_discovered_tools(&stored, Some(r#"[{"name":"list_zones"}]"#), T0 + 9)
        .await
        .unwrap();
    let got = s.get_service_by_id(&svc.id).await.unwrap().unwrap();
    assert!(!got.enabled);
    assert_eq!(got.audit_redaction_mode, AuditRedactionMode::KeysOnly);
    assert_eq!(got.config_json, r#"{"timeout_ms":5000}"#);
    assert_eq!(
        got.discovered_tools_json.as_deref(),
        Some(r#"[{"name":"list_zones"}]"#)
    );
    assert_eq!(got.tools_synced_at, Some(T0 + 9));

    let slugs: Vec<_> = s
        .list_services_for_vault(&v.id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.slug)
        .collect();
    assert_eq!(slugs, ["cloudflare", "github"]);
    assert!(s.delete_service(&gh.id).await.unwrap());
    assert_eq!(s.count_services_for_vault(&v.id).await.unwrap(), 1);
}

#[tokio::test]
async fn credentials_upsert_keeps_identity_and_validates_vault() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let url = f.service.upstream_url.as_deref();
    let cred = Credential {
        id: CredentialId::new(),
        vault_id: f.vault.id.clone(),
        service_id: f.service.id.clone(),
        credential_kind: CredentialKind::Oauth21Tokens,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: vec![1; 72],
        ciphertext: vec![2; 128],
        expires_at: Some(T0 + 3600),
        created_at: T0,
        updated_at: T0,
    };
    let first = s.upsert_credential(&cred, url).await.unwrap();
    assert_eq!(first.id, cred.id);

    let rotated = Credential {
        id: CredentialId::new(),
        ciphertext: vec![3; 128],
        created_at: T0 + 10,
        updated_at: T0 + 10,
        ..cred.clone()
    };
    let second = s.upsert_credential(&rotated, url).await.unwrap();
    assert_eq!(second.id, cred.id, "upsert keeps original id");
    assert_eq!(second.created_at, T0);
    assert_eq!(second.updated_at, T0 + 10);
    assert_eq!(second.ciphertext, vec![3; 128]);

    s.upsert_credential(
        &Credential {
            id: CredentialId::new(),
            credential_kind: CredentialKind::Oauth21Client,
            ..cred.clone()
        },
        url,
    )
    .await
    .unwrap();
    assert_eq!(
        s.list_credentials_for_service(&f.service.id)
            .await
            .unwrap()
            .len(),
        2
    );
    let got = s
        .get_credential_for_service(&f.service, CredentialKind::Oauth21Tokens)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.ciphertext, vec![3; 128]);
    assert!(
        s.get_credential_for_service(&f.service, CredentialKind::StaticSecret)
            .await
            .unwrap()
            .is_none()
    );

    let other_vault = vault(&f.user.id, "other");
    s.create_vault(&other_vault).await.unwrap();
    let err = s
        .upsert_credential(
            &Credential {
                vault_id: other_vault.id.clone(),
                ..cred.clone()
            },
            url,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Validation(_)), "{err:?}");

    assert_eq!(
        s.delete_credentials_for_service(&f.service.id)
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn oauth_flow_consume_is_single_use() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let now = now_ms();
    let flow = OAuthPendingFlow {
        state: "state-abc".to_string(),
        service_id: f.service.id.clone(),
        initiated_by_user: f.user.id.clone(),
        pkce_verifier_enc: vec![4; 48],
        redirect_uri: "https://mast.example.com/oauth/callback".to_string(),
        issuer: Some("https://auth.example.com".to_string()),
        token_endpoint: "https://auth.example.com/token".to_string(),
        client_id: "client-1".to_string(),
        client_secret_enc: None,
        expires_at: now + 600_000,
        created_at: now,
    };
    s.create_oauth_flow(&flow).await.unwrap();
    s.create_oauth_flow(&OAuthPendingFlow {
        state: "expired".to_string(),
        expires_at: now - 1,
        ..flow.clone()
    })
    .await
    .unwrap();
    s.create_oauth_flow(&OAuthPendingFlow {
        state: "purge-me".to_string(),
        expires_at: now - 1,
        ..flow.clone()
    })
    .await
    .unwrap();

    let got = s.consume_oauth_flow("state-abc").await.unwrap().unwrap();
    assert_eq!(got.client_id, "client-1");
    assert_eq!(got.pkce_verifier_enc, vec![4; 48]);
    assert!(s.consume_oauth_flow("state-abc").await.unwrap().is_none());
    assert!(
        s.consume_oauth_flow("never-existed")
            .await
            .unwrap()
            .is_none()
    );

    // Expired flows fail closed and are still burned.
    assert!(s.consume_oauth_flow("expired").await.unwrap().is_none());
    assert_eq!(s.purge_expired_oauth_flows(now).await.unwrap(), 1);
}

#[tokio::test]
async fn agents_and_tokens_round_trip() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    let a = agent(&alice.id, "workstation");
    s.create_agent(&a).await.unwrap();
    assert!(matches!(
        s.create_agent(&agent(&alice.id, "workstation")).await,
        Err(MastError::Conflict(_))
    ));
    assert_eq!(
        s.get_agent_by_owner_slug(&alice.id, "workstation")
            .await
            .unwrap()
            .unwrap()
            .id,
        a.id
    );
    assert_eq!(s.list_agents_for_user(&alice.id).await.unwrap().len(), 1);

    let tok = AgentToken {
        id: AgentTokenId::new(),
        agent_id: a.id.clone(),
        label: "default".to_string(),
        token_prefix: "mast_abcdefg".to_string(),
        token_hash: vec![5; 64],
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        created_at: T0,
    };
    s.create_agent_token(&tok).await.unwrap();
    assert!(matches!(
        s.create_agent_token(&AgentToken {
            id: AgentTokenId::new(),
            token_hash: vec![6; 64],
            ..tok.clone()
        })
        .await,
        Err(MastError::Conflict(_))
    ));

    s.touch_agent_token_last_used(&tok.id, T0 + 3)
        .await
        .unwrap();
    let got = s
        .get_agent_token_by_prefix("mast_abcdefg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.token_hash, vec![5; 64]);
    assert_eq!(got.last_used_at, Some(T0 + 3));

    assert!(s.revoke_agent_token(&tok.id, T0 + 4).await.unwrap());
    assert!(!s.revoke_agent_token(&tok.id, T0 + 5).await.unwrap());
    let toks = s.list_tokens_for_agent(&a.id).await.unwrap();
    assert_eq!(toks[0].revoked_at, Some(T0 + 4));

    assert!(s.delete_agent(&a.id).await.unwrap());
    assert!(
        s.get_agent_token_by_prefix("mast_abcdefg")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn grants_and_atomic_policy_rule_replacement() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    assert!(matches!(
        s.create_grant(&grant(&f.agent.id, &f.service.id, &f.user.id))
            .await,
        Err(MastError::Conflict(_))
    ));
    assert_eq!(
        s.get_grant_by_agent_and_service(&f.agent.id, &f.service.id)
            .await
            .unwrap()
            .unwrap()
            .id,
        f.grant.id
    );

    let mut g = f.grant.clone();
    g.unknown_tool_action = UnknownToolAction::Ask;
    g.max_pending_approvals = 5;
    g.revoked_at = Some(T0 + 1);
    s.update_grant(&g).await.unwrap();
    let got = s.get_grant_by_id(&g.id).await.unwrap().unwrap();
    assert_eq!(got.unknown_tool_action, UnknownToolAction::Ask);
    assert_eq!(got.max_pending_approvals, 5);
    assert_eq!(got.revoked_at, Some(T0 + 1));

    s.replace_policy_rules(
        &g.id,
        &[
            rule(&g.id, "delete_*", PolicyEffect::Ask, 50),
            rule(&g.id, "list_*", PolicyEffect::Allow, 10),
        ],
    )
    .await
    .unwrap();
    let caps: Vec<_> = s
        .list_policy_rules(&g.id)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.capability, r.effect))
        .collect();
    assert_eq!(
        caps,
        [
            ("list_*".to_string(), PolicyEffect::Allow),
            ("delete_*".to_string(), PolicyEffect::Ask)
        ]
    );

    // A failing replacement (duplicate id) leaves the previous rule set intact.
    let dup = rule(&g.id, "x", PolicyEffect::Deny, 1);
    let err = s
        .replace_policy_rules(&g.id, &[dup.clone(), dup])
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
    assert_eq!(s.list_policy_rules(&g.id).await.unwrap().len(), 2);

    // Rules addressed to another grant are rejected outright.
    let err = s
        .replace_policy_rules(&g.id, &[rule(&GrantId::new(), "x", PolicyEffect::Deny, 1)])
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Validation(_)));
    assert!(matches!(
        s.replace_policy_rules(&GrantId::new(), &[]).await,
        Err(MastError::NotFound(_))
    ));

    s.replace_policy_rules(&g.id, &[]).await.unwrap();
    assert!(s.list_policy_rules(&g.id).await.unwrap().is_empty());
    assert!(s.delete_grant(&g.id).await.unwrap());
    assert!(s.get_grant_by_id(&g.id).await.unwrap().is_none());
}

#[tokio::test]
async fn list_grants_for_user_is_isolated_across_users() {
    let s = store().await;
    let alice = fixture(&s, "alice").await;
    let bob = fixture(&s, "bob").await;
    let carol = user("carol");
    s.create_user(&carol).await.unwrap();

    // Bob's agent is granted access to Alice's service: visible to both, never to Carol.
    let shared = grant(&bob.agent.id, &alice.service.id, &alice.user.id);
    s.create_grant(&shared).await.unwrap();

    let ids = |gs: Vec<Grant>| gs.into_iter().map(|g| g.id).collect::<Vec<_>>();
    let id_set = |gs: Vec<Grant>| {
        gs.into_iter()
            .map(|g| g.id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let all = GrantListFilter::default();
    assert_eq!(
        id_set(s.list_grants_for_user(&alice.user.id, &all).await.unwrap()),
        std::collections::BTreeSet::from([alice.grant.id.clone(), shared.id.clone()])
    );
    assert_eq!(
        id_set(s.list_grants_for_user(&bob.user.id, &all).await.unwrap()),
        std::collections::BTreeSet::from([bob.grant.id.clone(), shared.id.clone()])
    );
    assert!(
        s.list_grants_for_user(&carol.id, &all)
            .await
            .unwrap()
            .is_empty()
    );

    let by_agent = GrantListFilter {
        agent_id: Some(bob.agent.id.clone()),
        ..Default::default()
    };
    assert_eq!(
        ids(s
            .list_grants_for_user(&alice.user.id, &by_agent)
            .await
            .unwrap()),
        vec![shared.id.clone()]
    );
    let by_vault = GrantListFilter {
        vault_id: Some(bob.vault.id.clone()),
        ..Default::default()
    };
    assert_eq!(
        ids(s
            .list_grants_for_user(&bob.user.id, &by_vault)
            .await
            .unwrap()),
        vec![bob.grant.id.clone()]
    );
    let by_service = GrantListFilter {
        service_id: Some(bob.service.id.clone()),
        ..Default::default()
    };
    assert!(
        s.list_grants_for_user(&alice.user.id, &by_service)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn approvals_decide_only_once_and_only_by_approver() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let mallory = user("mallory");
    s.create_user(&mallory).await.unwrap();
    let req = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&req, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    let expired = ApprovalRequest {
        id: ApprovalRequestId::new(),
        expires_at: T0 + 10,
        ..req.clone()
    };
    s.create_approval_request(&expired, f.service.upstream_url.as_deref())
        .await
        .unwrap();

    assert_eq!(
        s.count_pending_approvals_for_grant(&f.grant.id, T0)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        s.count_pending_approvals_for_grant(&f.grant.id, T0 + 10)
            .await
            .unwrap(),
        1
    );
    assert!(
        s.decide_approval_request(approve(&req, &mallory.id, T0))
            .await
            .unwrap()
            .is_none(),
        "non-approver cannot decide"
    );
    assert!(
        s.decide_approval_request(approve(&expired, &f.user.id, T0 + 20))
            .await
            .unwrap()
            .is_none(),
        "expired request cannot be decided"
    );

    let decided = s
        .decide_approval_request(approve(&req, &f.user.id, T0 + 1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decided.status, ApprovalStatus::Approved);
    assert_eq!(decided.decision_scope, Some(DecisionScope::Once));
    assert_eq!(decided.decided_by_user_id, Some(f.user.id.clone()));
    assert!(
        s.decide_approval_request(deny(&req, &f.user.id, T0 + 2))
            .await
            .unwrap()
            .is_none(),
        "second decision is rejected"
    );

    assert!(s.mark_approval_consumed(&req.id, T0 + 3).await.unwrap());
    assert!(!s.mark_approval_consumed(&req.id, T0 + 4).await.unwrap());
    let got = s.get_approval_request(&req.id).await.unwrap().unwrap();
    assert_eq!(got.status, ApprovalStatus::Consumed);
    assert_eq!(got.consumed_at, Some(T0 + 3));

    assert_eq!(listed(&s, &f.user.id, None).await.len(), 2);
    let pending = listed(&s, &f.user.id, Some(ApprovalStatus::Pending)).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request.id, expired.id);
    assert!(listed(&s, &mallory.id, None).await.is_empty());
}

#[tokio::test]
async fn recent_denials_are_found_by_exact_call_hash_within_window() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let req = approval(&f.grant, &f.user.id, vec![2; 64]);
    s.create_approval_request(&req, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    s.decide_approval_request(deny(&req, &f.user.id, T0 + 100))
        .await
        .unwrap()
        .unwrap();

    let found = s
        .find_recent_denied_approval(&f.grant.id, &[2; 64], T0)
        .await
        .unwrap();
    assert_eq!(found.unwrap().request.id, req.id);
    assert!(
        s.find_recent_denied_approval(&f.grant.id, &[2; 64], T0 + 101)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_recent_denied_approval(&f.grant.id, &[3; 64], T0)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn leases_prefer_exact_call_and_respect_ttl_and_revocation() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let req = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&req, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    let base = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: req.id.clone(),
        grant_id: f.grant.id.clone(),
        capability: "delete_dns".to_string(),
        call_hash: None,
        remaining_uses: None,
        expires_at: FAR_FUTURE,
        revoked_at: None,
        created_at: T0,
    };
    let ttl = base.clone();
    let exact = EphemeralLease {
        id: LeaseId::new(),
        call_hash: Some(vec![1; 64]),
        remaining_uses: Some(1),
        ..base.clone()
    };
    let revoked = EphemeralLease {
        id: LeaseId::new(),
        revoked_at: Some(T0),
        ..base.clone()
    };
    for l in [&ttl, &exact, &revoked] {
        s.create_lease(l, f.service.upstream_url.as_deref())
            .await
            .unwrap();
    }
    assert_eq!(
        s.list_active_leases(&f.grant.id, "delete_dns", T0)
            .await
            .unwrap()
            .len(),
        2
    );

    let first = claim_any(&s, &f.grant, "delete_dns", &[1; 64], T0)
        .await
        .unwrap();
    assert_eq!(first.id, exact.id, "exact call-bound lease preferred");
    assert_eq!(first.remaining_uses, Some(0));

    // Exhausted exact lease falls through to the unlimited TTL lease.
    for _ in 0..3 {
        let next = claim_any(&s, &f.grant, "delete_dns", &[1; 64], T0)
            .await
            .unwrap();
        assert_eq!(next.id, ttl.id);
        assert_eq!(next.remaining_uses, None);
    }
    assert_eq!(
        s.list_active_leases(&f.grant.id, "delete_dns", T0)
            .await
            .unwrap()
            .len(),
        1
    );

    assert!(
        claim_any(&s, &f.grant, "delete_dns", &[1; 64], FAR_FUTURE)
            .await
            .is_none(),
        "expired leases never match"
    );
    assert!(
        claim_any(&s, &f.grant, "other_tool", &[1; 64], T0)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn a_claim_only_ever_spends_one_of_its_candidates() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let stranger = fixture(&s, "bob").await;
    let url = f.service.upstream_url.as_deref();
    let hash = vec![1; 64];
    let mut leases = Vec::new();
    for expires_at in [FAR_FUTURE, FAR_FUTURE + 1] {
        let req = approval(&f.grant, &f.user.id, hash.clone());
        s.create_approval_request(&req, url).await.unwrap();
        let lease = EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: req.id,
            grant_id: f.grant.id.clone(),
            capability: "delete_dns".to_string(),
            call_hash: Some(hash.clone()),
            remaining_uses: Some(1),
            expires_at,
            revoked_at: None,
            created_at: T0,
        };
        s.create_lease(&lease, url).await.unwrap();
        leases.push(lease);
    }
    let [other, wanted] = leases.try_into().unwrap();
    let left = async || {
        let left = s.list_active_leases(&f.grant.id, "delete_dns", T0).await;
        left.unwrap()
    };
    let good = new_token(&s, &f.agent.id, None).await;
    let expired = new_token(&s, &f.agent.id, Some(T0 + 1)).await;
    let revoked = new_token(&s, &f.agent.id, None).await;
    assert!(s.revoke_agent_token(&revoked, T0).await.unwrap());
    let foreign = new_token(&s, &stranger.agent.id, None).await;
    let named = [lease_ref(&wanted)];
    let ask = rule(&f.grant.id, "delete_dns", PolicyEffect::Ask, 0);
    s.append_policy_rule(&ask).await.unwrap();
    let rules = [ask.clone()];
    let claim = LeaseClaim {
        leases: &named,
        token_id: &good,
        grant: &f.grant,
        service: &f.service,
        rules: &rules,
        capability: "delete_dns",
        call_hash: &hash,
        now_ms: T0,
    };

    // Every part has to match. The other Lease would match the call, but is no candidate.
    let mixed = [LeaseRef {
        lease_id: wanted.id.clone(),
        approval_id: other.approval_request_id.clone(),
    }];
    let unknown = [LeaseRef {
        lease_id: LeaseId::new(),
        approval_id: wanted.approval_request_id.clone(),
    }];
    let edited = [PolicyRule {
        constraints_json: r#"{"arg_equals":{"zone":"a"}}"#.into(),
        ..ask.clone()
    }];
    let recreated = [PolicyRule {
        id: PolicyRuleId::new(),
        ..ask
    }];
    let no_token = AgentTokenId::new();
    #[rustfmt::skip]
    let refused = [
        ("no candidate", LeaseClaim { leases: &[], ..claim }),
        ("unknown Lease", LeaseClaim { leases: &unknown, ..claim }),
        ("other approval", LeaseClaim { leases: &mixed, ..claim }),
        ("other Grant", LeaseClaim { grant: &stranger.grant, ..claim }),
        ("other Service", LeaseClaim { service: &stranger.service, ..claim }),
        ("no Policy Rules", LeaseClaim { rules: &[], ..claim }),
        ("edited Policy Rule", LeaseClaim { rules: &edited, ..claim }),
        ("recreated Policy Rule", LeaseClaim { rules: &recreated, ..claim }),
        ("other capability", LeaseClaim { capability: "other_tool", ..claim }),
        ("other call", LeaseClaim { call_hash: &[9; 64], ..claim }),
        ("expired Lease", LeaseClaim { now_ms: FAR_FUTURE + 1, ..claim }),
        ("unknown token", LeaseClaim { token_id: &no_token, ..claim }),
        ("expired token", LeaseClaim { token_id: &expired, ..claim }),
        ("revoked token", LeaseClaim { token_id: &revoked, ..claim }),
        ("other Agent's token", LeaseClaim { token_id: &foreign, ..claim }),
    ];
    for (case, claim) in refused {
        assert!(s.claim_lease(claim).await.unwrap().is_none(), "{case}");
        assert_eq!(left().await.len(), 2, "{case}");
    }
    for ended in [
        Grant {
            revoked_at: Some(T0),
            ..f.grant.clone()
        },
        Grant {
            expires_at: Some(T0 + 1),
            ..f.grant.clone()
        },
        Grant {
            unknown_tool_action: UnknownToolAction::Ask,
            ..f.grant.clone()
        },
    ] {
        s.update_grant(&ended).await.unwrap();
        assert!(s.claim_lease(claim).await.unwrap().is_none());
        assert_eq!(left().await.len(), 2);
    }
    s.update_grant(&f.grant).await.unwrap();
    #[rustfmt::skip]
    let changed = [
        Service { enabled: false, ..f.service.clone() },
        Service { auth_mode: AuthMode::None, ..f.service.clone() },
        Service { config_json: r#"{"allow_loopback":true}"#.into(), ..f.service.clone() },
    ];
    for service in changed {
        s.update_service(&service).await.unwrap();
        assert!(s.claim_lease(claim).await.unwrap().is_none());
        assert_eq!(left().await.len(), 2);
    }
    // What does not concern the call may change.
    let renamed = Service {
        display_name: "Renamed".into(),
        ..f.service.clone()
    };
    s.update_service(&renamed).await.unwrap();

    let claimed = s.claim_lease(claim).await.unwrap().unwrap();
    assert_eq!(claimed.id, wanted.id);
    assert_eq!(claimed.remaining_uses, Some(0));
    assert!(s.claim_lease(claim).await.unwrap().is_none(), "used up");
    assert_eq!(left().await.len(), 1);
    assert_eq!(left().await[0].id, other.id);
    s.revoke_leases_for_grant(&f.grant.id, T0).await.unwrap();
    let both = [lease_ref(&other), lease_ref(&wanted)];
    let claim = LeaseClaim {
        leases: &both,
        ..claim
    };
    assert!(s.claim_lease(claim).await.unwrap().is_none(), "revoked");
}

/// The rows of `f`, but granted by `granter`.
async fn regrant(s: &SqliteStore, f: &Fixture, granter: &UserId) -> Grant {
    s.delete_grant(&f.grant.id).await.unwrap();
    let grant = Grant {
        granted_by_user_id: granter.clone(),
        ..f.grant.clone()
    };
    s.create_grant(&grant).await.unwrap();
    grant
}

/// The same as `mast_access::agent::grant_is_effective`, and the granter has to be enabled.
#[tokio::test]
async fn a_claim_needs_a_granter_who_may_still_grant_the_agent() {
    use VaultMemberRole::*;
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let bob = user("bob");
    s.create_user(&bob).await.unwrap();
    let hash = vec![1; 64];
    // Alice owns the Vault and the Agent. Bob owns another Agent.
    let bobs = agent(&bob.id, "bobs");
    s.create_agent(&bobs).await.unwrap();
    let foreign = regrant(&s, &f, &bob.id).await;
    let own = Grant {
        id: GrantId::new(),
        agent_id: bobs.id.clone(),
        ..foreign.clone()
    };
    s.create_grant(&own).await.unwrap();

    for (role, may_grant_foreign, may_grant_own) in [
        (Some(Owner), true, true),
        (Some(Editor), true, true),
        (Some(Member), false, true),
        (None, false, false),
    ] {
        s.remove_vault_member(&f.vault.id, &bob.id).await.unwrap();
        if let Some(role) = role {
            let member = VaultMember {
                vault_id: f.vault.id.clone(),
                user_id: bob.id.clone(),
                role,
                added_by_user_id: Some(f.user.id.clone()),
                created_at: T0,
                updated_at: T0,
            };
            s.upsert_vault_member(&member).await.unwrap();
        }
        for (grant, may_grant) in [(&foreign, may_grant_foreign), (&own, may_grant_own)] {
            for disabled in [false, true] {
                let disabled_at = disabled.then_some(T0);
                sqlx::query("UPDATE users SET disabled_at = ? WHERE id = ?")
                    .bind(disabled_at)
                    .bind(bob.id.as_str())
                    .execute(&raw)
                    .await
                    .unwrap();
                let req = approval(grant, &f.user.id, hash.clone());
                let url = f.service.upstream_url.as_deref();
                s.create_approval_request(&req, url).await.unwrap();
                let lease = EphemeralLease {
                    id: LeaseId::new(),
                    approval_request_id: req.id,
                    grant_id: grant.id.clone(),
                    capability: "delete_dns".to_string(),
                    call_hash: Some(hash.clone()),
                    remaining_uses: Some(1),
                    expires_at: FAR_FUTURE,
                    revoked_at: None,
                    created_at: T0,
                };
                s.create_lease(&lease, url).await.unwrap();
                let claimed = claim_any(&s, grant, "delete_dns", &hash, T0).await;
                let expected = may_grant && !disabled;
                let own = grant.id == own.id;
                let context = format!("{role:?} own={own} disabled={disabled}");
                assert_eq!(claimed.is_some(), expected, "{context}");
                let left = s.list_active_leases(&grant.id, "delete_dns", T0).await;
                assert_eq!(left.unwrap().len(), usize::from(!expected), "{context}");
                s.revoke_leases_for_grant(&grant.id, T0).await.unwrap();
            }
        }
    }
}

/// Whoever granted it access, and however the owner came to be disabled.
#[tokio::test]
async fn a_claim_needs_an_agent_whose_owner_is_enabled() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let bob = user("bob");
    s.create_user(&bob).await.unwrap();
    let member = VaultMember {
        vault_id: f.vault.id.clone(),
        user_id: bob.id.clone(),
        role: VaultMemberRole::Owner,
        added_by_user_id: Some(f.user.id.clone()),
        created_at: T0,
        updated_at: T0,
    };
    s.upsert_vault_member(&member).await.unwrap();
    let grant = regrant(&s, &f, &bob.id).await;
    let hash = vec![1; 64];
    let url = f.service.upstream_url.as_deref();
    let req = approval(&grant, &bob.id, hash.clone());
    s.create_approval_request(&req, url).await.unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: req.id,
        grant_id: grant.id.clone(),
        capability: "delete_dns".to_string(),
        call_hash: Some(hash.clone()),
        remaining_uses: Some(1),
        expires_at: FAR_FUTURE,
        revoked_at: None,
        created_at: T0,
    };
    s.create_lease(&lease, url).await.unwrap();

    for disabled_at in [Some(T0), None] {
        sqlx::query("UPDATE users SET disabled_at = ? WHERE id = ?")
            .bind(disabled_at)
            .bind(f.user.id.as_str())
            .execute(&raw)
            .await
            .unwrap();
        let claimed = claim_any(&s, &grant, "delete_dns", &hash, T0).await;
        assert_eq!(claimed.is_none(), disabled_at.is_some());
    }
}

/// What ends while a claim waits for the write lock.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ends {
    Nothing,
    Lease,
    Token,
    Grant,
}

/// `BEGIN IMMEDIATE` can wait for another writer until the Lease, the token or the Grant is over.
#[tokio::test]
async fn nothing_that_ends_while_a_claim_waits_for_the_write_lock_is_good_enough() {
    let case = async |ends: Ends, named: bool| {
        let db = TempDb::new();
        let s = SqliteStore::connect(&db.url()).await.unwrap();
        let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
        let f = fixture(&s, "alice").await;
        let url = f.service.upstream_url.as_deref();
        let hash = vec![1; 64];
        let asked_at = now_ms();
        let soon = asked_at + 1_000;
        let until = |what: Ends| if ends == what { soon } else { FAR_FUTURE };
        let mut leases = Vec::new();
        for _ in 0..2 {
            let req = approval(&f.grant, &f.user.id, hash.clone());
            s.create_approval_request(&req, url).await.unwrap();
            let lease = EphemeralLease {
                id: LeaseId::new(),
                approval_request_id: req.id,
                grant_id: f.grant.id.clone(),
                capability: "delete_dns".to_string(),
                call_hash: Some(hash.clone()),
                remaining_uses: Some(1),
                expires_at: until(Ends::Lease),
                revoked_at: None,
                created_at: asked_at,
            };
            s.create_lease(&lease, url).await.unwrap();
            leases.push(lease_ref(&lease));
        }
        let token_id = new_token(&s, &f.agent.id, Some(until(Ends::Token))).await;
        let grant = Grant {
            expires_at: Some(until(Ends::Grant)),
            ..f.grant.clone()
        };
        s.update_grant(&grant).await.unwrap();

        // Either the one that an approval named, or all that match the call.
        let candidates = if named { &leases[1..] } else { &leases[..] };
        let writer = raw.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let claim = async {
            assert!(now_ms() < soon, "all still good when it was asked for");
            s.claim_lease(LeaseClaim {
                leases: candidates,
                token_id: &token_id,
                grant: &grant,
                service: &f.service,
                rules: &[],
                capability: "delete_dns",
                call_hash: &hash,
                now_ms: asked_at,
            })
            .await
            .unwrap()
        };
        let release = async {
            let left = u64::try_from(soon - now_ms()).unwrap_or(0);
            tokio::time::sleep(std::time::Duration::from_millis(left + 50)).await;
            writer.rollback().await.unwrap();
        };
        let (claimed, ()) = tokio::join!(claim, release);
        let context = format!("{ends:?} named={named}");
        assert_eq!(claimed.is_some(), ends == Ends::Nothing, "{context}");
        // As of then, so that an expired one is listed, too.
        let left = s
            .list_active_leases(&grant.id, "delete_dns", asked_at)
            .await;
        let left = left.unwrap();
        assert_eq!(left.len(), 2 - usize::from(claimed.is_some()), "{context}");
        assert!(left.iter().all(|lease| lease.remaining_uses == Some(1)));
        if let Some(claimed) = claimed.filter(|_| named) {
            assert_eq!(claimed.id, leases[1].lease_id);
        }
    };
    tokio::join!(
        case(Ends::Nothing, false),
        case(Ends::Nothing, true),
        case(Ends::Lease, false),
        case(Ends::Lease, true),
        case(Ends::Token, false),
        case(Ends::Token, true),
        case(Ends::Grant, false),
        case(Ends::Grant, true),
    );
}

#[tokio::test]
async fn exact_lease_does_not_match_a_different_call() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let req = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&req, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    s.create_lease(
        &EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: req.id.clone(),
            grant_id: f.grant.id.clone(),
            capability: "delete_dns".to_string(),
            call_hash: Some(vec![1; 64]),
            remaining_uses: Some(1),
            expires_at: FAR_FUTURE,
            revoked_at: None,
            created_at: T0,
        },
        f.service.upstream_url.as_deref(),
    )
    .await
    .unwrap();
    assert!(
        claim_any(&s, &f.grant, "delete_dns", &[9; 64], T0)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn notification_channels_round_trip() {
    let s = store().await;
    let alice = user("alice");
    let bob = user("bob");
    s.create_user(&alice).await.unwrap();
    s.create_user(&bob).await.unwrap();
    let ch = NotificationChannel {
        id: NotificationChannelId::new(),
        user_id: alice.id.clone(),
        kind: NotificationChannelKind::Ntfy,
        display_name: "phone".to_string(),
        config_enc: vec![7; 40],
        enabled: true,
        created_at: T0,
        updated_at: T0,
    };
    s.create_notification_channel(&ch).await.unwrap();
    let got = s.get_notification_channel(&ch.id).await.unwrap().unwrap();
    assert_eq!(got.kind, NotificationChannelKind::Ntfy);
    assert_eq!(got.config_enc, vec![7; 40]);
    assert!(got.enabled);
    assert_eq!(
        s.list_notification_channels_for_user(&alice.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        s.list_notification_channels_for_user(&bob.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.delete_notification_channel_with_audit(&ch.id, &alice.id, T0)
            .await
            .unwrap()
    );
    assert!(s.get_notification_channel(&ch.id).await.unwrap().is_none());
}

#[tokio::test]
async fn audit_append_chains_and_list_filters() {
    let s = store().await;
    let owner = UserId::new();
    let svc = ServiceId::new();
    let e1 = s.append_audit_event(audit_event("first")).await.unwrap();
    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev_hash, AUDIT_GENESIS_PREV_HASH.to_vec());

    let mut denied = audit_event("denied");
    denied.decision = AuditDecision::Deny;
    denied.owner_user_id = Some(owner.clone());
    denied.service_id = Some(svc.clone());
    denied.actor_id = Some("agent-2".to_string());
    let e2 = s.append_audit_event(denied).await.unwrap();
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.prev_hash, e1.event_hash);
    for i in 0..5 {
        s.append_audit_event(audit_event(&format!("bulk-{i}")))
            .await
            .unwrap();
    }

    let all = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(all.len(), 7);
    assert_valid_chain(&all);

    let page = s
        .list_audit_events(&AuditListFilter {
            limit: Some(3),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.iter().map(|e| e.seq).collect::<Vec<_>>(), [7, 6, 5]);
    let next = s
        .list_audit_events(&AuditListFilter {
            limit: Some(3),
            before_seq: Some(5),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(next.iter().map(|e| e.seq).collect::<Vec<_>>(), [4, 3, 2]);

    for filter in [
        AuditListFilter {
            decision: Some(AuditDecision::Deny),
            ..Default::default()
        },
        AuditListFilter {
            service_id: Some(svc.clone()),
            ..Default::default()
        },
        AuditListFilter {
            actor_id: Some("agent-2".to_string()),
            ..Default::default()
        },
        AuditListFilter {
            owner_user_id: Some(owner.clone()),
            ..Default::default()
        },
    ] {
        let got = s.list_audit_events(&filter).await.unwrap();
        assert_eq!(got.len(), 1, "{filter:?}");
        assert_eq!(got[0].seq, 2);
    }
}

#[tokio::test]
async fn audit_chain_detects_tampering() {
    let s = store().await;
    for i in 0..3 {
        s.append_audit_event(audit_event(&format!("e{i}")))
            .await
            .unwrap();
    }
    let mut events = s.list_all_audit_events_ordered().await.unwrap();
    events[1].reason = "rewritten".to_string();
    let result = std::panic::catch_unwind(|| assert_valid_chain(&events));
    assert!(result.is_err(), "modified event must break the chain");
}

#[tokio::test]
async fn stale_vault_writes_never_roll_back_a_key_rotation() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    // A settings PATCH that loaded the Vault before a concurrent key rotation.
    let mut stale = s.get_vault_by_id(&f.vault.id).await.unwrap().unwrap();
    s.rotate_vault_key_atomic(&f.vault.id, 2, &[], &[], &f.user.id, T0 + 1)
        .await
        .unwrap();
    stale.display_name = "Renamed".into();
    s.update_vault(&stale).await.unwrap();

    let got = s.get_vault_by_id(&f.vault.id).await.unwrap().unwrap();
    assert_eq!(got.display_name, "Renamed");
    assert_eq!(
        got.kek_version, 2,
        "only rotate_vault_key_atomic may change kek_version"
    );
}

#[tokio::test]
async fn credentials_sealed_under_a_superseded_vault_key_are_rejected() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    s.rotate_vault_key_atomic(&f.vault.id, 2, &[], &[], &f.user.id, T0 + 1)
        .await
        .unwrap();
    let mut credential = Credential {
        id: CredentialId::new(),
        vault_id: f.vault.id.clone(),
        service_id: f.service.id.clone(),
        credential_kind: CredentialKind::StaticSecret,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: vec![1; 72],
        ciphertext: vec![2; 128],
        expires_at: None,
        created_at: T0,
        updated_at: T0,
    };
    assert!(matches!(
        s.upsert_credential(&credential, f.service.upstream_url.as_deref())
            .await,
        Err(MastError::Conflict(_))
    ));
    credential.key_version = 2;
    s.upsert_credential(&credential, f.service.upstream_url.as_deref())
        .await
        .unwrap();
}

/// Rotation re-encrypts what it read earlier. A token refresh stored in between has the
/// same key version, so only the ciphertext reveals it.
#[tokio::test]
async fn key_rotation_never_overwrites_a_concurrent_credential_refresh() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let read_by_rotation = Credential {
        id: CredentialId::new(),
        vault_id: f.vault.id.clone(),
        service_id: f.service.id.clone(),
        credential_kind: CredentialKind::Oauth21Tokens,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: vec![1; 72],
        ciphertext: vec![1; 128],
        expires_at: None,
        created_at: T0,
        updated_at: T0,
    };
    s.upsert_credential(&read_by_rotation, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    let refreshed = Credential {
        ciphertext: vec![2; 128],
        // Same millisecond: a timestamp could not tell the two apart.
        ..read_by_rotation.clone()
    };
    s.upsert_credential(&refreshed, f.service.upstream_url.as_deref())
        .await
        .unwrap();

    let reencrypted = ReencryptedCredential {
        previous_ciphertext: read_by_rotation.ciphertext.clone(),
        credential: Credential {
            key_version: 2,
            ciphertext: vec![3; 128],
            ..read_by_rotation.clone()
        },
    };
    let result = s
        .rotate_vault_key_atomic(&f.vault.id, 2, &[], &[reencrypted], &f.user.id, T0 + 1)
        .await;
    assert!(matches!(result, Err(MastError::Conflict(_))), "{result:?}");
    let stored = s
        .get_credential_for_service(&f.service, CredentialKind::Oauth21Tokens)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.ciphertext, refreshed.ciphertext);
    assert_eq!(stored.key_version, 1);
    let vault = s.get_vault_by_id(&f.vault.id).await.unwrap().unwrap();
    assert_eq!(vault.kek_version, 1, "the whole rotation rolls back");
}

#[tokio::test]
async fn moving_a_service_cancels_its_approvals_and_leases() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let old_url = f.service.upstream_url.clone();
    let pending = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&pending, old_url.as_deref())
        .await
        .unwrap();
    let lease = ttl_lease(&pending);
    s.create_lease(&lease, old_url.as_deref()).await.unwrap();
    let usable = async || {
        s.list_active_leases(&f.grant.id, &pending.capability, T0)
            .await
            .unwrap()
            .len()
    };
    let status = async || {
        s.get_approval_request(&pending.id)
            .await
            .unwrap()
            .unwrap()
            .status
    };

    let mut service = f.service.clone();
    service.display_name = "Renamed".into();
    s.update_service(&service).await.unwrap();
    assert_eq!(
        (usable().await, status().await),
        (1, ApprovalStatus::Pending)
    );

    service.upstream_url = Some("https://moved.example.test/mcp".into());
    s.update_service(&service).await.unwrap();
    assert_eq!(
        (usable().await, status().await),
        (0, ApprovalStatus::Expired)
    );
    assert!(
        s.decide_approval_request(approve(&pending, &f.user.id, T0))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn disabling_an_agent_cancels_its_approvals_and_leases_for_good() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let other = agent(&f.user.id, "other");
    s.create_agent(&other).await.unwrap();
    let other_grant = grant(&other.id, &f.service.id, &f.user.id);
    s.create_grant(&other_grant).await.unwrap();
    let url = f.service.upstream_url.as_deref();
    let hold = async |grant: &Grant| {
        let pending = approval(grant, &f.user.id, vec![1; 64]);
        s.create_approval_request(&pending, url).await.unwrap();
        s.create_lease(&ttl_lease(&pending), url).await.unwrap();
        pending
    };
    // Usable Leases, the status, and whether the sealed arguments are still there.
    let state = async |request: &ApprovalRequest| {
        let leases = s.list_active_leases(&request.grant_id, &request.capability, T0);
        let leases = leases.await.unwrap().len();
        let stored = s.get_approval_request(&request.id).await.unwrap().unwrap();
        (leases, stored.status, stored.full_args_enc.is_some())
    };
    let update = async |patch: AgentPatch, now_ms: i64| {
        let before_events = s.list_all_audit_events_ordered().await.unwrap().len();
        let agent = s
            .update_agent(&f.agent.id, &f.user.id, patch, now_ms)
            .await
            .unwrap();
        let stored = s.get_agent_by_id(&f.agent.id).await.unwrap().unwrap();
        assert_eq!(agent.disabled_at, stored.disabled_at);
        let events = s.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(events.len(), before_events + 1);
        let last = events.last().unwrap();
        assert_eq!(last.event_type, "agent.updated");
        let meta: serde_json::Value = serde_json::from_str(&last.sanitized_meta_json).unwrap();
        (
            stored.disabled_at,
            meta["disabled_changed"].as_bool().unwrap(),
        )
    };
    let set_disabled = |disabled: bool| AgentPatch {
        disabled: Some(disabled),
        ..AgentPatch::default()
    };
    let rename = || AgentPatch {
        display_name: Some("Renamed".into()),
        ..AgentPatch::default()
    };
    let live = (1, ApprovalStatus::Pending, true);
    let gone = (0, ApprovalStatus::Expired, false);

    let first = hold(&f.grant).await;
    let untouched = hold(&other_grant).await;
    assert_eq!(update(rename(), T0 + 1).await, (None, false));
    assert_eq!(update(set_disabled(false), T0 + 1).await, (None, false));
    assert_eq!(state(&first).await, live);

    assert_eq!(
        update(set_disabled(true), T0 + 2).await,
        (Some(T0 + 2), true)
    );
    assert_eq!(state(&first).await, gone);

    // Neither disabling it again nor another edit moves or clears `disabled_at`.
    assert_eq!(
        update(set_disabled(true), T0 + 3).await,
        (Some(T0 + 2), false)
    );
    assert_eq!(update(rename(), T0 + 3).await, (Some(T0 + 2), false));

    // What a call from before the Agent was disabled adds late does not come back to life.
    let late = hold(&f.grant).await;
    assert_eq!(update(set_disabled(false), T0 + 4).await, (None, true));
    assert_eq!(state(&first).await, gone);
    assert_eq!(state(&late).await, gone);
    assert_eq!(state(&untouched).await, live);

    let missing = s
        .update_agent(&AgentId::new(), &f.user.id, rename(), T0)
        .await;
    assert!(matches!(missing, Err(MastError::NotFound(_))));
}

/// If appending `agent.updated` fails, the Agent row, approvals, and Leases stay untouched.
#[tokio::test]
async fn a_failed_audit_append_rolls_back_agent_update() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let url = f.service.upstream_url.as_deref();
    let disabled = s
        .update_agent(
            &f.agent.id,
            &f.user.id,
            AgentPatch {
                disabled: Some(true),
                ..AgentPatch::default()
            },
            T0 + 1,
        )
        .await
        .unwrap();
    assert_eq!(disabled.disabled_at, Some(T0 + 1));

    let late = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&late, url).await.unwrap();
    s.create_lease(&ttl_lease(&late), url).await.unwrap();

    let mut conn = SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER fault BEFORE INSERT ON audit_events \
         WHEN NEW.event_type = 'agent.updated' \
         BEGIN SELECT RAISE(ABORT, 'injected fault'); END",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    let failed = s
        .update_agent(
            &f.agent.id,
            &f.user.id,
            AgentPatch {
                display_name: Some("Should Roll Back".into()),
                disabled: Some(false),
                ..AgentPatch::default()
            },
            T0 + 2,
        )
        .await;
    assert!(failed.is_err());

    // The Agent stays disabled with its original name, and its pending approval/Lease remain.
    let stored = s.get_agent_by_id(&f.agent.id).await.unwrap().unwrap();
    assert_eq!(stored.disabled_at, Some(T0 + 1));
    assert_eq!(stored.display_name, f.agent.display_name);
    let req = s.get_approval_request(&late.id).await.unwrap().unwrap();
    assert_eq!(req.status, ApprovalStatus::Pending);
    assert_eq!(
        s.list_active_leases(&f.grant.id, &late.capability, T0)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 1);

    // Once the fault clears, re-enabling succeeds and appends the audit event atomically.
    sqlx::query("DROP TRIGGER fault")
        .execute(&mut conn)
        .await
        .unwrap();
    let enabled = s
        .update_agent(
            &f.agent.id,
            &f.user.id,
            AgentPatch {
                disabled: Some(false),
                ..AgentPatch::default()
            },
            T0 + 3,
        )
        .await
        .unwrap();
    assert_eq!(enabled.disabled_at, None);
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 2);
}

/// Work that loaded the Service before the move must not recreate what it cancelled.
#[tokio::test]
async fn approvals_and_leases_for_a_replaced_endpoint_are_rejected() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let old_url = f.service.upstream_url.clone();
    let mut service = f.service.clone();
    service.upstream_url = Some("https://moved.example.test/mcp".into());
    s.update_service(&service).await.unwrap();

    let request = approval(&f.grant, &f.user.id, vec![1; 64]);
    let stale = s
        .create_approval_request(&request, old_url.as_deref())
        .await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    let url = service.upstream_url.as_deref();
    s.create_approval_request(&request, url).await.unwrap();
    let lease = ttl_lease(&request);
    let stale = s.create_lease(&lease, old_url.as_deref()).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    s.create_lease(&lease, url).await.unwrap();
}

fn draft(capability: &str, effect: PolicyEffect, priority: i64) -> RuleDraft {
    RuleDraft {
        capability: capability.into(),
        effect,
        constraints: RuleConstraints::Json("{}".into()),
        priority,
    }
}

fn write_as(actor: &UserId, grant: &Grant) -> GrantWrite {
    GrantWrite {
        actor: actor.clone(),
        grant_id: grant.id.clone(),
        unknown_tool_action: None,
        max_pending_approvals: None,
        deny_cooldown_seconds: None,
        rules: None,
        revoked: None,
        expected: GrantExpectation::default(),
        edit: GrantEdit::Rules,
        now_ms: T0 + 5,
    }
}

async fn revision(s: &SqliteStore, id: &GrantId) -> String {
    let grant = s.get_grant_by_id(id).await.unwrap().unwrap();
    grant_revision(&grant, &s.list_policy_rules(id).await.unwrap())
}

fn expecting(grant_revision: String) -> GrantExpectation {
    GrantExpectation {
        grant_revision: Some(grant_revision),
        ..Default::default()
    }
}

#[tokio::test]
async fn writing_a_grant_policy_is_atomic_conditional_and_skips_no_ops() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let id = &f.grant.id;
    let request = approval(&f.grant, &f.user.id, vec![1; 64]);
    s.create_approval_request(&request, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    let lease = async |s: &SqliteStore| {
        s.create_lease(&ttl_lease(&request), f.service.upstream_url.as_deref())
            .await
            .unwrap();
    };
    let leases = async |s: &SqliteStore| {
        s.list_active_leases(&request.grant_id, &request.capability, T0)
            .await
            .unwrap()
            .len()
    };
    let ids = async |s: &SqliteStore| -> Vec<PolicyRuleId> {
        let rules = s.list_policy_rules(id).await.unwrap();
        rules.into_iter().map(|r| r.id).collect()
    };
    let events = async |s: &SqliteStore| s.list_all_audit_events_ordered().await.unwrap();
    let write = || write_as(&f.user.id, &f.grant);
    // Two rules for one capability, one of them with priority 0, are distinct.
    let policy = || {
        vec![
            draft("send", PolicyEffect::Deny, 0),
            draft("send", PolicyEffect::Allow, 100),
        ]
    };

    lease(&s).await;
    let saved = s
        .write_grant_policy(GrantWrite {
            unknown_tool_action: Some(UnknownToolAction::Ask),
            rules: Some(policy()),
            expected: GrantExpectation {
                rule_ids: Some(vec![]),
                ..Default::default()
            },
            ..write()
        })
        .await
        .unwrap();
    assert_eq!(saved.unknown_tool_action, UnknownToolAction::Ask);
    assert_eq!(saved.max_pending_approvals, f.grant.max_pending_approvals);
    assert_eq!((leases(&s).await, events(&s).await.len()), (0, 1));

    // The same policy in another order changes nothing.
    lease(&s).await;
    let before = ids(&s).await;
    let mut reversed = policy();
    reversed.reverse();
    s.write_grant_policy(GrantWrite {
        rules: Some(reversed),
        ..write()
    })
    .await
    .unwrap();
    assert_eq!(ids(&s).await, before);
    assert_eq!((leases(&s).await, events(&s).await.len()), (1, 1));

    // A rule promoted meanwhile makes the draft stale. Settings are not half-applied.
    s.append_policy_rule(&rule(id, "other", PolicyEffect::Allow, 0))
        .await
        .unwrap();
    let stale = s
        .write_grant_policy(GrantWrite {
            unknown_tool_action: Some(UnknownToolAction::Deny),
            rules: Some(vec![]),
            expected: GrantExpectation {
                rule_ids: Some(before),
                ..Default::default()
            },
            ..write()
        })
        .await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    assert_eq!(ids(&s).await.len(), 3);
    let stored = s.get_grant_by_id(id).await.unwrap().unwrap();
    assert_eq!(stored.unknown_tool_action, UnknownToolAction::Ask);
    assert_eq!((leases(&s).await, events(&s).await.len()), (1, 1));

    let missing = s
        .write_grant_policy(GrantWrite {
            grant_id: GrantId::new(),
            ..write()
        })
        .await;
    assert!(matches!(missing, Err(MastError::NotFound(_))));
}

#[tokio::test]
async fn a_grant_revision_covers_settings_and_an_empty_rule_set() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let id = &f.grant.id;
    let loaded = revision(&s, id).await;
    let pending = |max| GrantWrite {
        max_pending_approvals: Some(max),
        rules: Some(vec![]),
        expected: expecting(loaded.clone()),
        ..write_as(&f.user.id, &f.grant)
    };
    s.write_grant_policy(pending(7)).await.unwrap();
    let second = s.write_grant_policy(pending(8)).await;
    assert!(matches!(second, Err(MastError::Conflict(_))), "{second:?}");

    // A settings-only write is conditional too, and leaves other fields alone.
    let patch = |cooldown, expected| GrantWrite {
        deny_cooldown_seconds: Some(cooldown),
        expected,
        ..write_as(&f.user.id, &f.grant)
    };
    let stale = s
        .write_grant_policy(patch(9, expecting(loaded.clone())))
        .await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    let saved = s
        .write_grant_policy(patch(9, GrantExpectation::default()))
        .await
        .unwrap();
    assert_eq!(
        (saved.max_pending_approvals, saved.deny_cooldown_seconds),
        (7, 9)
    );

    // The Audit Event describes what was committed, not what the writer had loaded.
    let events = s.list_all_audit_events_ordered().await.unwrap();
    let meta: serde_json::Value =
        serde_json::from_str(&events.last().unwrap().sanitized_meta_json).unwrap();
    assert_eq!(meta["max_pending_approvals"], 7);
    assert_eq!(meta["deny_cooldown_seconds"], 9);
    assert_eq!(meta["unknown_tool_action"], "deny");
    assert_eq!(meta["revoked"], false);
}

#[tokio::test]
async fn restoring_is_explicit_and_bound_to_the_revoked_state_that_was_seen() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let id = &f.grant.id;
    // What a restore is planned against: the Grant and the Service it applies to.
    let on_service = |grant_revision| GrantExpectation {
        service_revision: Some(service_revision(&f.service)),
        ..expecting(grant_revision)
    };
    let set_revoked = |revoked, expected| GrantWrite {
        revoked: Some(revoked),
        expected,
        ..write_as(&f.user.id, &f.grant)
    };
    let replace = |revoked, expected| GrantWrite {
        rules: Some(vec![draft("x", PolicyEffect::Allow, 1)]),
        ..set_revoked(revoked, expected)
    };
    let active = revision(&s, id).await;
    s.write_grant_policy(set_revoked(true, GrantExpectation::default()))
        .await
        .unwrap();

    // Planned while active: neither a replacement nor a fill survives the revocation.
    for write in [
        GrantWrite {
            revoked: None,
            ..replace(false, expecting(active.clone()))
        },
        replace(false, on_service(active)),
        GrantWrite {
            revoked: None,
            ..replace(
                false,
                GrantExpectation {
                    active: true,
                    ..Default::default()
                },
            )
        },
    ] {
        let refused = s.write_grant_policy(write).await;
        assert!(
            matches!(refused, Err(MastError::Conflict(_))),
            "{refused:?}"
        );
    }
    let unbound = s
        .write_grant_policy(replace(false, GrantExpectation::default()))
        .await;
    assert!(
        matches!(unbound, Err(MastError::Validation(_))),
        "{unbound:?}"
    );

    // Without restore intent, a new policy is saved but the Grant stays revoked.
    let seen = revision(&s, id).await;
    let saved = s
        .write_grant_policy(GrantWrite {
            revoked: None,
            ..replace(false, expecting(seen.clone()))
        })
        .await
        .unwrap();
    assert!(saved.revoked_at.is_some());
    // That was another editor's replacement, so the first restore plan is stale.
    let stale = s
        .write_grant_policy(set_revoked(false, on_service(seen)))
        .await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");

    let current = revision(&s, id).await;
    // Knowing only one of the two is not a review.
    let service_only = GrantExpectation {
        grant_revision: None,
        ..on_service(current.clone())
    };
    for partial in [expecting(current.clone()), service_only] {
        let refused = s.write_grant_policy(set_revoked(false, partial)).await;
        assert!(
            matches!(refused, Err(MastError::Validation(_))),
            "{refused:?}"
        );
    }
    let mut moved = f.service.clone();
    moved.upstream_url = Some("https://other.example.com/mcp".into());
    s.update_service(&moved).await.unwrap();
    for write in [
        set_revoked(false, on_service(current.clone())),
        replace(false, on_service(current.clone())),
    ] {
        let refused = s.write_grant_policy(write).await;
        assert!(
            matches!(refused, Err(MastError::Conflict(_))),
            "{refused:?}"
        );
    }
    s.update_service(&f.service).await.unwrap();
    let restored = s
        .write_grant_policy(set_revoked(false, on_service(current.clone())))
        .await
        .unwrap();
    assert_eq!(restored.revoked_at, None);
    let events = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.last().unwrap().reason, "grant restored");

    // Expiry counts as inactive when the write commits.
    s.update_grant(&Grant {
        expires_at: Some(T0),
        ..restored
    })
    .await
    .unwrap();
    let expired = GrantExpectation {
        active: true,
        ..Default::default()
    };
    let refused = s
        .write_grant_policy(GrantWrite {
            revoked: None,
            ..replace(false, expired)
        })
        .await;
    assert!(
        matches!(refused, Err(MastError::Conflict(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_manager_demoted_before_the_write_lock_can_no_longer_write() {
    let s = store().await;
    let owner = fixture(&s, "alice").await;
    let editor = fixture(&s, "bob").await;
    let member = |role| VaultMember {
        vault_id: owner.vault.id.clone(),
        user_id: editor.user.id.clone(),
        role,
        added_by_user_id: Some(owner.user.id.clone()),
        created_at: T0,
        updated_at: T0,
    };
    s.upsert_vault_member(&member(VaultMemberRole::Editor))
        .await
        .unwrap();
    let write = |grant: &Grant| GrantWrite {
        rules: Some(vec![draft("x", PolicyEffect::Allow, 1)]),
        ..write_as(&editor.user.id, grant)
    };
    let new_grant = |agent: &AgentId| NewGrant {
        grant: grant(agent, &owner.service.id, &editor.user.id),
        rules: vec![],
        expected_service_revision: None,
    };
    s.write_grant_policy(write(&owner.grant)).await.unwrap();

    // The route has already accepted the editor when the owner demotes them.
    s.upsert_vault_member(&member(VaultMemberRole::Member))
        .await
        .unwrap();
    for refused in [
        s.write_grant_policy(write(&owner.grant)).await.map(drop),
        s.write_grant_policy(GrantWrite {
            revoked: Some(true),
            ..write_as(&editor.user.id, &owner.grant)
        })
        .await
        .map(drop),
        s.create_grant_policy(new_grant(&owner.agent.id)).await,
    ] {
        assert!(
            matches!(refused, Err(MastError::Forbidden(_))),
            "{refused:?}"
        );
    }
    // A member still manages what they granted to their own Agent, but nothing once removed.
    let own = new_grant(&editor.agent.id);
    s.create_grant_policy(own.clone()).await.unwrap();
    s.write_grant_policy(write(&own.grant)).await.unwrap();
    s.remove_vault_member(&owner.vault.id, &editor.user.id)
        .await
        .unwrap();
    let gone = s.write_grant_policy(write(&own.grant)).await;
    assert!(matches!(gone, Err(MastError::NotFound(_))), "{gone:?}");
}

#[tokio::test]
async fn writes_are_bound_to_the_service_that_was_reviewed() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let current =
        async |s: &SqliteStore| s.get_service_by_id(&f.service.id).await.unwrap().unwrap();
    s.update_service_discovered_tools(&f.service, Some(r#"[{"name":"a"}]"#), T0 + 1)
        .await
        .unwrap();
    let reviewed = service_revision(&current(&s).await);
    // Syncing the same tools again is not a change.
    let synced = current(&s).await;
    s.update_service_discovered_tools(&synced, Some(r#"[{"name":"a"}]"#), T0 + 2)
        .await
        .unwrap();
    // A sync that started before that one finished may carry older tools.
    for started_from in [&f.service, &synced] {
        let older = s
            .update_service_discovered_tools(started_from, Some(r#"[{"name":"old"}]"#), T0 + 9)
            .await;
        assert!(matches!(older, Err(MastError::Conflict(_))), "{older:?}");
    }
    assert_eq!(current(&s).await.tools_synced_at, Some(T0 + 2));
    let write = |revision: &str| GrantWrite {
        rules: Some(vec![draft("a", PolicyEffect::Allow, 1)]),
        expected: GrantExpectation {
            service_revision: Some(revision.to_owned()),
            ..Default::default()
        },
        ..write_as(&f.user.id, &f.grant)
    };
    s.write_grant_policy(write(&reviewed)).await.unwrap();

    // An editor points the Service elsewhere while a sync of the old endpoint is running.
    let before_move = current(&s).await;
    let mut moved = before_move.clone();
    moved.upstream_url = Some("https://other.example.com/mcp".into());
    moved.updated_at = T0 + 3;
    s.update_service(&moved).await.unwrap();
    let late = s
        .update_service_discovered_tools(&before_move, Some(r#"[{"name":"old"}]"#), T0 + 4)
        .await;
    assert!(matches!(late, Err(MastError::Conflict(_))), "{late:?}");
    assert_eq!(
        current(&s).await.discovered_tools_json,
        before_move.discovered_tools_json
    );

    let stale = s.write_grant_policy(write(&reviewed)).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    s.delete_grant(&f.grant.id).await.unwrap();
    let create = |revision: String| {
        s.create_grant_policy(NewGrant {
            grant: grant(&f.agent.id, &f.service.id, &f.user.id),
            rules: vec![],
            expected_service_revision: Some(revision),
        })
    };
    assert!(matches!(
        create(reviewed).await,
        Err(MastError::Conflict(_))
    ));
    create(service_revision(&current(&s).await)).await.unwrap();
}

#[tokio::test]
async fn creating_a_grant_with_rules_is_all_or_nothing() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let new = NewGrant {
        grant: grant(&f.agent.id, &f.service.id, &f.user.id),
        rules: vec![draft("x", PolicyEffect::Deny, 1)],
        expected_service_revision: None,
    };
    // The fixture already granted this pair.
    let duplicate = s.create_grant_policy(new.clone()).await;
    assert!(matches!(duplicate, Err(MastError::Conflict(_))));
    assert!(s.list_all_audit_events_ordered().await.unwrap().is_empty());
    s.delete_grant(&f.grant.id).await.unwrap();

    let too_large = NewGrant {
        rules: vec![draft(&"x".repeat(MAX_POLICY_BYTES), PolicyEffect::Deny, 1)],
        ..new.clone()
    };
    let refused = s.create_grant_policy(too_large).await;
    assert!(
        matches!(refused, Err(MastError::Validation(_))),
        "{refused:?}"
    );
    assert!(s.get_grant_by_id(&new.grant.id).await.unwrap().is_none());

    s.create_grant_policy(new.clone()).await.unwrap();
    assert_eq!(s.list_policy_rules(&new.grant.id).await.unwrap().len(), 1);
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 1);
}

#[tokio::test]
async fn plain_members_do_not_list_other_users_agents_grants() {
    let s = store().await;
    let alice = fixture(&s, "alice").await;
    let bob = fixture(&s, "bob").await;
    let on_alices = grant(&bob.agent.id, &alice.service.id, &alice.user.id);
    s.create_grant(&on_alices).await.unwrap();
    let listed = async |filter: &GrantListFilter| -> Vec<GrantId> {
        let found = s.list_grants_for_user(&bob.user.id, filter).await.unwrap();
        found.into_iter().map(|g| g.id).collect()
    };
    let by_agent = GrantListFilter {
        agent_id: Some(alice.agent.id.clone()),
        ..Default::default()
    };
    let by_service = GrantListFilter {
        service_id: Some(alice.service.id.clone()),
        ..Default::default()
    };
    let member = |role| VaultMember {
        vault_id: alice.vault.id.clone(),
        user_id: bob.user.id.clone(),
        role,
        added_by_user_id: None,
        created_at: T0,
        updated_at: T0,
    };
    s.upsert_vault_member(&member(VaultMemberRole::Member))
        .await
        .unwrap();
    // Only the Grant of Bob's own Agent.
    assert_eq!(listed(&by_agent).await, []);
    assert_eq!(listed(&by_service).await, vec![on_alices.id.clone()]);

    s.upsert_vault_member(&member(VaultMemberRole::Editor))
        .await
        .unwrap();
    assert_eq!(listed(&by_agent).await, vec![alice.grant.id.clone()]);
    assert_eq!(listed(&by_service).await.len(), 2);
}

#[tokio::test]
async fn refreshing_a_metadata_document_client_keeps_its_codes_and_registered_clients() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let client = |client_id: &str, name: &str, kind, cached_until| InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: client_id.into(),
        client_name: name.into(),
        redirect_uris_json: "[]".into(),
        client_kind: kind,
        cached_until,
        created_at: 1,
    };
    use InboundOAuthClientKind::{Cimd, Dcr};
    let url = "https://app.example.test/client.json";
    let first = client(url, "First", Cimd, Some(10));
    s.upsert_inbound_oauth_client(&first).await.unwrap();
    s.create_inbound_oauth_code(&InboundOAuthCode {
        code_hash: vec![1; 32],
        client_id: url.into(),
        client_name: "First".into(),
        agent_id: f.agent.id.clone(),
        user_id: f.user.id.clone(),
        redirect_uri: "https://app.example.test/cb".into(),
        code_challenge: "c".into(),
        expires_at: 100,
        created_at: 1,
    })
    .await
    .unwrap();
    s.upsert_inbound_oauth_client(&client(url, "Second", Cimd, Some(20)))
        .await
        .unwrap();
    let stored = s.get_inbound_oauth_client(url).await.unwrap().unwrap();
    assert_eq!(stored.id, first.id);
    assert_eq!(stored.client_name, "Second");
    assert_eq!((stored.client_kind, stored.cached_until), (Cimd, Some(20)));
    // An expired client stays for as long as a code refers to it.
    assert_eq!(s.purge_expired_inbound_oauth_clients(20).await.unwrap(), 0);
    let code = s.consume_inbound_oauth_code(&[1; 32], 50).await.unwrap();
    let code = code.expect("the refresh must not delete codes");
    assert_eq!(code.client_name, "First", "the approved name");

    let registered = client("mast_oc_1", "Registered", Dcr, None);
    s.create_inbound_oauth_client(&registered).await.unwrap();
    let error = s
        .upsert_inbound_oauth_client(&client("mast_oc_1", "Taken", Cimd, Some(20)))
        .await
        .unwrap_err();
    assert!(matches!(error, MastError::Conflict(_)), "{error:?}");
    assert!(s.upsert_inbound_oauth_client(&registered).await.is_err());
    let stored = s.get_inbound_oauth_client("mast_oc_1").await.unwrap();
    assert_eq!(stored.unwrap().client_name, "Registered");

    assert_eq!(s.purge_expired_inbound_oauth_clients(19).await.unwrap(), 0);
    assert_eq!(s.purge_expired_inbound_oauth_clients(20).await.unwrap(), 1);
    assert!(s.get_inbound_oauth_client(url).await.unwrap().is_none());
    // Registered clients never expire.
    let stored = s.get_inbound_oauth_client("mast_oc_1").await.unwrap();
    assert!(stored.is_some());
}

#[tokio::test]
async fn a_client_row_made_for_a_code_does_not_outlive_it() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let url = "https://app.example.test/client.json";
    let code = |hash: u8, client_id: &str| InboundOAuthCode {
        code_hash: vec![hash; 32],
        client_id: client_id.into(),
        client_name: "App".into(),
        agent_id: f.agent.id.clone(),
        user_id: f.user.id.clone(),
        redirect_uri: "https://app.example.test/cb".into(),
        code_challenge: "c".into(),
        expires_at: 100,
        created_at: 1,
    };
    let row = async || s.get_inbound_oauth_client(url).await.unwrap();

    // Expired: removed by the next sweep.
    let first = code(1, url);
    s.create_inbound_oauth_document_code(&first).await.unwrap();
    assert_eq!(row().await.unwrap().cached_until, Some(0));
    assert_eq!(s.purge_expired_inbound_oauth_codes(100).await.unwrap(), 1);
    let purged = s.purge_expired_inbound_oauth_clients(100).await.unwrap();
    assert_eq!(purged, 1);

    // Used too late: removed all the same.
    s.create_inbound_oauth_document_code(&first).await.unwrap();
    let late = s.consume_inbound_oauth_code(&[1; 32], 100).await.unwrap();
    assert!(late.is_none());
    assert!(row().await.is_none());

    // A document cached in its own right is neither replaced nor removed.
    let cached = InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: url.into(),
        client_name: "Cached".into(),
        redirect_uris_json: "[]".into(),
        client_kind: InboundOAuthClientKind::Cimd,
        cached_until: Some(500),
        created_at: 1,
    };
    s.upsert_inbound_oauth_client(&cached).await.unwrap();
    s.create_inbound_oauth_document_code(&first).await.unwrap();
    let used = s.consume_inbound_oauth_code(&[1; 32], 50).await.unwrap();
    assert_eq!(used.unwrap().client_name, "App");
    assert_eq!(row().await.unwrap().client_name, "Cached");
}

#[tokio::test]
async fn lightweight_token_and_service_lookups_skip_catalog_and_sibling_tokens() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    s.update_service_discovered_tools(&f.service, Some(r#"[{"name":"read"}]"#), T0 + 10)
        .await
        .unwrap();

    let full = s.get_service_by_id(&f.service.id).await.unwrap().unwrap();
    assert_eq!(
        full.discovered_tools_json.as_deref(),
        Some(r#"[{"name":"read"}]"#)
    );
    let slim = s
        .get_service_by_id_without_catalog(&f.service.id)
        .await
        .unwrap()
        .unwrap();
    assert!(slim.discovered_tools_json.is_none());
    assert_eq!(slim.id, full.id);
    assert_eq!(slim.vault_id, full.vault_id);
    assert_eq!(slim.upstream_url, full.upstream_url);
    assert_eq!(slim.config_json, full.config_json);
    assert_eq!(slim.auth_mode, full.auth_mode);
    assert_eq!(slim.enabled, full.enabled);
    assert_eq!(slim.tools_synced_at, full.tools_synced_at);

    let tok_a = AgentToken {
        id: AgentTokenId::new(),
        agent_id: f.agent.id.clone(),
        label: "a".into(),
        token_prefix: "mast_ag_aaaa".into(),
        token_hash: vec![1; 64],
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        created_at: T0,
    };
    let tok_b = AgentToken {
        id: AgentTokenId::new(),
        agent_id: f.agent.id.clone(),
        label: "b".into(),
        token_prefix: "mast_ag_bbbb".into(),
        token_hash: vec![2; 64],
        expires_at: Some(T0 + 500),
        revoked_at: None,
        last_used_at: None,
        created_at: T0 + 1,
    };
    s.create_agent_token(&tok_a).await.unwrap();
    s.create_agent_token(&tok_b).await.unwrap();

    let got = s.get_agent_token_by_id(&tok_b.id).await.unwrap().unwrap();
    assert_eq!(got.id, tok_b.id);
    assert_eq!(got.agent_id, f.agent.id);
    assert_eq!(got.expires_at, Some(T0 + 500));
    assert!(
        s.get_agent_token_by_id(&AgentTokenId::new())
            .await
            .unwrap()
            .is_none()
    );
}
