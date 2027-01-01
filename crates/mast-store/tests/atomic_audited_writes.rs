//! Every audited write is stored together with its Audit Event, or not at all: each of them runs
//! once while the audit log cannot be written, and once after that was repaired.

mod common;

use common::*;
use mast_core::*;
use mast_store::*;

struct World {
    store: SqliteStore,
    f: Fixture,
    bob: User,
    db: TempDb,
}

impl World {
    async fn new() -> Self {
        let db = TempDb::new();
        let store = SqliteStore::connect(&db.url()).await.unwrap();
        let f = fixture(&store, "alice").await;
        let bob = user("bob");
        store.create_user(&bob).await.unwrap();
        Self { store, f, bob, db }
    }

    async fn event_types(&self) -> Vec<String> {
        let events = self.store.list_all_audit_events_ordered().await.unwrap();
        assert_valid_chain(&events);
        events.into_iter().map(|event| event.event_type).collect()
    }

    /// `write` has to change nothing at all when its Audit Event cannot be stored, and to append
    /// exactly `events` when it can.
    async fn atomic<T>(&self, events: &[&str], write: impl AsyncFn() -> MastResult<T>) -> T {
        let rows = self.db.rows().await;
        let audited = self.event_types().await;

        self.db.break_inserts("audit_events").await;
        let Err(error) = write().await else {
            panic!("{events:?}: succeeded without its Audit Event");
        };
        assert!(error.to_string().contains("injected fault"), "{error:?}");
        self.db.repair().await;
        assert!(self.db.rows().await == rows, "{events:?}: not rolled back");
        assert_eq!(self.event_types().await, audited);

        let written = write().await.unwrap();
        assert!(self.db.rows().await != rows, "{events:?}: wrote nothing");
        assert_eq!(self.event_types().await[audited.len()..], *events);
        written
    }

    /// `write` has nothing to do, so there is nothing to audit.
    async fn no_op(&self, write: impl AsyncFn() -> MastResult<bool>) {
        let (rows, audited) = (self.db.rows().await, self.event_types().await);
        assert!(!write().await.unwrap());
        assert!(self.db.rows().await == rows);
        assert_eq!(self.event_types().await, audited);
    }

    async fn last_meta(&self) -> serde_json::Value {
        let events = self.store.list_all_audit_events_ordered().await.unwrap();
        serde_json::from_str(&events.last().unwrap().sanitized_meta_json).unwrap()
    }
}

fn client(kind: InboundOAuthClientKind) -> InboundOAuthClient {
    InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: "mast_oc_editor".into(),
        client_name: "Editor".into(),
        redirect_uris_json: r#"["https://editor.example.com/callback"]"#.into(),
        client_kind: kind,
        cached_until: None,
        created_at: T0,
    }
}

fn code(f: &Fixture, client_id: &str) -> InboundOAuthCode {
    InboundOAuthCode {
        code_hash: client_id.as_bytes().to_vec(),
        client_id: client_id.into(),
        client_name: "Editor".into(),
        agent_id: f.agent.id.clone(),
        user_id: f.user.id.clone(),
        redirect_uri: "https://editor.example.com/callback".into(),
        code_challenge: "challenge".into(),
        expires_at: FAR_FUTURE,
        created_at: T0,
    }
}

fn wrapper(vault: &VaultId, user: Option<&UserId>, kek_version: i64) -> VaultKeyWrapper {
    VaultKeyWrapper {
        id: VaultKeyWrapperId::new(),
        vault_id: vault.clone(),
        user_id: user.cloned(),
        wrapper_kind: match user {
            Some(_) => WrapperKind::UserPqWrapped,
            None => WrapperKind::HostSealed,
        },
        suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
        kek_version,
        kdf_params_json: None,
        wrapped_vk: vec![1; 72],
        created_at: T0,
    }
}

fn session(user: &User, step_up_method: &str) -> UserSession {
    let id = SessionId::new();
    UserSession {
        token_hash: id.as_str().as_bytes().to_vec(),
        id,
        user_id: user.id.clone(),
        step_up_at: Some(T0),
        step_up_method: Some(step_up_method.into()),
        expires_at: FAR_FUTURE,
        created_at: T0,
    }
}

fn passkey(user: &User) -> UserPasskey {
    UserPasskey {
        id: PasskeyId::new(),
        user_id: user.id.clone(),
        label: "laptop".into(),
        credential_id: vec![1; 16],
        cose_alg: -7,
        passkey_json: "{}".into(),
        last_used_at: None,
        created_at: T0,
    }
}

fn recovery_codes(user: &User, first: u8) -> Vec<UserMfaRecoveryCode> {
    (first..first + 3)
        .map(|n| UserMfaRecoveryCode {
            id: MfaRecoveryCodeId::new(),
            user_id: user.id.clone(),
            code_hash: vec![n; 32],
            used_at: None,
            created_at: T0,
        })
        .collect()
}

#[tokio::test]
async fn an_inbound_client_registration_that_cannot_be_audited_leaves_no_client() {
    let w = World::new().await;
    let client = client(InboundOAuthClientKind::Dcr);
    let stored = async || {
        let found = w.store.get_inbound_oauth_client(&client.client_id).await;
        found.unwrap().is_some()
    };

    w.db.break_inserts("audit_events").await;
    let refused = w.store.create_inbound_oauth_client(&client).await;
    assert!(matches!(refused, Err(MastError::Storage(_))), "{refused:?}");
    assert!(!stored().await, "orphan client");
    assert!(w.event_types().await.is_empty());
    w.db.repair().await;

    // The same registration works afterwards, so nothing of it was left behind.
    w.store.create_inbound_oauth_client(&client).await.unwrap();
    assert!(stored().await);
    assert_eq!(w.event_types().await, ["oauth.inbound_client_registered"]);
    assert_eq!(w.last_meta().await["client_id"], "mast_oc_editor");

    // Nor is a registration audited that was not stored.
    let again = w.store.create_inbound_oauth_client(&client).await;
    assert!(matches!(again, Err(MastError::Conflict(_))), "{again:?}");
    assert_eq!(w.event_types().await.len(), 1);
}

#[tokio::test]
async fn only_registered_clients_are_audited_as_registrations() {
    let w = World::new().await;
    let document = client(InboundOAuthClientKind::Cimd);
    let refused = w.store.create_inbound_oauth_client(&document).await;
    assert!(matches!(refused, Err(MastError::Validation(_))));
    assert!(w.event_types().await.is_empty());
}

#[tokio::test]
async fn inbound_authorizations_are_atomic() {
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let registered = client(InboundOAuthClientKind::Dcr);
    s.create_inbound_oauth_client(&registered).await.unwrap();
    let consent = code(f, &registered.client_id);
    let event = ["oauth.inbound_authorized"];
    w.atomic(&event, async || s.create_inbound_oauth_code(&consent).await)
        .await;
    assert_eq!(w.last_meta().await["client_kind"], "dcr");

    // Includes the client row that exists only for this code.
    let consent = code(f, "https://editor.example.com/client.json");
    w.atomic(&event, async || {
        s.create_inbound_oauth_document_code(&consent).await
    })
    .await;
    assert_eq!(w.last_meta().await["client_kind"], "cimd");
}

#[tokio::test]
async fn agent_writes_are_atomic() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user.id);
    let agent = agent(alice, "laptop");
    w.atomic(&["agent.created"], async || {
        s.create_agent_with_audit(&agent, alice).await
    })
    .await;
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: agent.id.clone(),
        label: "cli".into(),
        token_prefix: "mast_abcdefg".into(),
        token_hash: vec![3; 32],
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        created_at: T0,
    };
    w.atomic(&["agent.token_created"], async || {
        s.create_agent_token_with_audit(&token, alice).await
    })
    .await;
    let revoke = async || s.revoke_agent_token_with_audit(&token.id, alice, T0).await;
    assert!(w.atomic(&["agent.token_revoked"], revoke).await);
    w.no_op(revoke).await;
    let delete = async || s.delete_agent_with_audit(&agent.id, alice, T0).await;
    assert!(w.atomic(&["agent.deleted"], delete).await);
    w.no_op(delete).await;
}

#[tokio::test]
async fn vault_writes_are_atomic() {
    let w = World::new().await;
    let (s, f, alice) = (&w.store, &w.f, &w.f.user.id);
    let renamed = Vault {
        display_name: "Renamed".into(),
        updated_at: T0 + 1,
        ..f.vault.clone()
    };
    w.atomic(&["vault.updated"], async || {
        s.update_vault_with_audit(&renamed, alice).await
    })
    .await;
    let kit = wrapper(&f.vault.id, None, 1);
    w.atomic(&["mcp.tool_call"], async || {
        s.add_vault_key_wrapper_with_audit(&kit, audit_event("exported"))
            .await
    })
    .await;
    let next = [wrapper(&f.vault.id, None, 2)];
    w.atomic(&["vault.key_rotated"], async || {
        s.rotate_vault_key_atomic(&f.vault.id, 2, &next, &[], alice, T0)
            .await
    })
    .await;
    assert_eq!(w.last_meta().await["kek_version"], 2);
    let delete = async || s.delete_vault_with_audit(&f.vault.id, alice, T0).await;
    assert!(w.atomic(&["vault.deleted"], delete).await);
    w.no_op(delete).await;
}

#[tokio::test]
async fn membership_writes_are_atomic() {
    let w = World::new().await;
    let (s, vault, alice, bob) = (&w.store, &w.f.vault.id, &w.f.user.id, &w.bob.id);
    let member = VaultMember {
        vault_id: vault.clone(),
        user_id: bob.clone(),
        role: VaultMemberRole::Member,
        added_by_user_id: Some(alice.clone()),
        created_at: T0,
        updated_at: T0,
    };
    let key = wrapper(vault, Some(bob), 1);
    w.atomic(&["vault.member_added"], async || {
        s.add_vault_member(&member, Some(&key), alice).await
    })
    .await;
    assert_eq!(s.list_vault_key_wrappers(vault).await.unwrap().len(), 1);

    // Adding someone again neither changes their role nor replaces their key.
    let owner = VaultMember {
        role: VaultMemberRole::Owner,
        ..member.clone()
    };
    let other_key = wrapper(vault, Some(bob), 1);
    let again = s.add_vault_member(&owner, Some(&other_key), alice).await;
    assert!(matches!(again, Err(MastError::Conflict(_))), "{again:?}");
    let keys = s.list_vault_key_wrappers(vault).await.unwrap();
    assert_eq!(keys[0].id, key.id);
    // And nobody gets a key that is for someone else.
    let alices_key = wrapper(vault, Some(alice), 1);
    let foreign = s.add_vault_member(&owner, Some(&alices_key), alice).await;
    assert!(matches!(foreign, Err(MastError::Validation(_))));

    let change = async |user: &UserId, role| {
        s.change_vault_member_role(vault, user, role, alice, T0 + 1)
            .await
    };
    let promoted = w
        .atomic(&["vault.member_updated"], async || {
            change(bob, VaultMemberRole::Editor).await
        })
        .await;
    assert_eq!(promoted.role, VaultMemberRole::Editor);
    assert_eq!(promoted.created_at, T0);
    let meta = w.last_meta().await.to_string();
    assert!(meta.contains("editor") && meta.contains("member"), "{meta}");
    let last_owner = change(alice, VaultMemberRole::Member).await;
    assert!(matches!(last_owner, Err(MastError::Conflict(_))));

    let remove = async || {
        s.remove_vault_member_with_audit(vault, bob, alice, T0)
            .await
    };
    assert!(w.atomic(&["vault.member_removed"], remove).await);
    assert!(s.list_vault_key_wrappers(vault).await.unwrap().is_empty());
    w.no_op(remove).await;
    // A role change does not bring back a member who was removed meanwhile.
    let gone = change(bob, VaultMemberRole::Editor).await;
    assert!(matches!(gone, Err(MastError::NotFound(_))), "{gone:?}");
    assert!(s.get_vault_member(vault, bob).await.unwrap().is_none());
}

#[tokio::test]
async fn a_panic_lock_revokes_every_lease_or_none() {
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let request = approval(&f.grant, &f.user.id, vec![1; 32]);
    let endpoint = f.service.upstream_url.as_deref();
    s.create_approval_request(&request, endpoint).await.unwrap();
    s.create_lease(&ttl_lease(&request), endpoint)
        .await
        .unwrap();
    let vaults = [f.vault.id.clone()];
    w.atomic(&["vault.panic_lock"], async || {
        s.revoke_leases_for_panic_lock(&vaults, &vaults, &f.user.id, T0)
            .await
    })
    .await;
    let left = s.list_active_leases(&f.grant.id, &request.capability, T0);
    assert!(left.await.unwrap().is_empty());
}

#[tokio::test]
async fn service_and_grant_writes_are_atomic() {
    let w = World::new().await;
    let (s, f, alice) = (&w.store, &w.f, &w.f.user.id);
    let patch = ServicePatch {
        actor: alice.clone(),
        requires_admin: false,
        expected_service_revision: None,
        service: Service {
            display_name: "Renamed".into(),
            ..f.service.clone()
        },
        invalidation: CredentialInvalidation::All,
        clear_oauth_flows: true,
        expire_approvals_and_leases: true,
        clear_discovered_tools: true,
        replacement_credential: None,
        audit_event: audit_event("patched"),
    };
    w.atomic(&["mcp.tool_call"], async || {
        s.apply_service_patch(patch.clone()).await
    })
    .await;
    let delete = async || s.delete_grant_with_audit(&f.grant.id, alice, T0).await;
    assert!(w.atomic(&["grant.deleted"], delete).await);
    w.no_op(delete).await;
    let delete = async || s.delete_service_with_audit(&f.service.id, alice, T0).await;
    assert!(w.atomic(&["service.deleted"], delete).await);
    w.no_op(delete).await;
}

#[tokio::test]
async fn bundle_writes_are_atomic() {
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let bundle = Bundle {
        id: BundleId::new(),
        owner_user_id: f.user.id.clone(),
        slug: "daily".into(),
        display_name: "Daily".into(),
        description: String::new(),
        created_at: T0,
        updated_at: T0,
    };
    let services = [BundleService {
        id: BundleServiceId::new(),
        bundle_id: bundle.id.clone(),
        service_id: f.service.id.clone(),
        tool_prefix: "cf".into(),
        position: 0,
        created_at: T0,
    }];
    w.atomic(&["bundle.created"], async || {
        s.create_bundle_with_audit(&bundle, &services).await
    })
    .await;
    w.atomic(&["bundle.updated"], async || {
        s.update_bundle(&bundle, Some(&[])).await
    })
    .await;
    let delete = async || s.delete_bundle(&bundle.id, T0).await;
    assert!(w.atomic(&["bundle.deleted"], delete).await);
    w.no_op(delete).await;
}

#[tokio::test]
async fn invite_writes_are_atomic() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user.id);
    let invite = |token: u8| UserInvite {
        id: UserInviteId::new(),
        email: Some("carol@example.com".into()),
        role: UserRole::Admin,
        token_hash: vec![token; 32],
        created_by_user_id: alice.clone(),
        accepted_by_user_id: None,
        expires_at: FAR_FUTURE,
        accepted_at: None,
        created_at: T0,
    };
    let (withdrawn, accepted) = (invite(1), invite(2));
    w.atomic(&["user.invite_created"], async || {
        s.create_invite(&withdrawn).await
    })
    .await;
    let delete = async || s.delete_invite(&withdrawn.id, alice, T0).await;
    assert!(w.atomic(&["user.invite_deleted"], delete).await);
    w.no_op(delete).await;

    s.create_invite(&accepted).await.unwrap();
    let carol = user("carol");
    let home = vault(&carol.id, "personal");
    let key = wrapper(&home.id, None, 1);
    w.atomic(&["user.registered"], async || {
        s.accept_invite_and_create_user(&accepted.token_hash, &carol, &home, &key, T0)
            .await
    })
    .await;
    // As stored: the role comes from the invite.
    assert_eq!(w.last_meta().await["role"], "admin");
}

#[tokio::test]
async fn login_and_step_up_writes_are_atomic() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user);
    let sso = session(alice, "oidc");
    w.atomic(&["mcp.tool_call"], async || {
        s.create_session_with_audit(&sso, audit_event("login"))
            .await
    })
    .await;
    w.atomic(&["mcp.tool_call"], async || {
        s.update_session_step_up_with_audit(&sso.id, T0 + 1, "totp", audit_event("step-up"))
            .await
    })
    .await;
    let login = session(alice, "password");
    let proof = LoginProof::Password {
        hash: alice.password_hash.as_deref().unwrap(),
    };
    let log_in = async || {
        let events = vec![audit_event("verified"), audit_event("login")];
        s.create_session_with_proof(&login, &proof, events).await
    };
    assert!(w.atomic(&["mcp.tool_call"; 2], log_in).await);

    // A proof that no longer holds logs nobody in, and says nothing of a login.
    let wrong = LoginProof::Password { hash: "other" };
    let late = session(alice, "password");
    w.no_op(async || {
        s.create_session_with_proof(&late, &wrong, vec![audit_event("login")])
            .await
    })
    .await;
}

#[tokio::test]
async fn factor_writes_are_atomic() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user);
    let id = &alice.id;
    let key = passkey(alice);
    w.atomic(&["auth.passkey_registered"], async || {
        s.create_passkey(&key).await
    })
    .await;
    w.atomic(&["mfa.policy_updated"], async || {
        s.set_user_require_strong_auth(id, true, None, T0).await
    })
    .await;
    let refused = s.delete_passkey(id, &key.id, T0).await;
    assert!(matches!(refused, Err(MastError::Conflict(_))));

    let secret = vec![7; 40];
    let keep = session(alice, "passkey");
    s.create_session(&keep).await.unwrap();
    let enroll = async || {
        s.upsert_pending_totp(&UserTotp {
            user_id: id.clone(),
            suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
            secret_enc: secret.clone(),
            enabled: false,
            last_used_step: None,
            setup_session_id: Some(keep.id.clone()),
            failed_attempts: 0,
            locked_until: None,
            created_at: T0,
            enabled_at: None,
        })
        .await
        .unwrap();
    };
    enroll().await;
    let codes = recovery_codes(alice, 1);
    let enable = async || {
        s.enable_user_totp_and_replace_recovery_codes(id, &secret, 1, &codes, &keep.id, T0, T0)
            .await
    };
    assert!(w.atomic(&["mfa.enrolled"], enable).await);
    w.no_op(enable).await;

    let spend = async || {
        s.consume_recovery_code(
            id,
            &secret,
            &codes[0].code_hash,
            |left| RecoveryCodeUse::Login {
                recovery_codes_remaining: left,
            },
            T0,
        )
        .await
    };
    assert!(w.atomic(&["mfa.recovery_code_used"], spend).await);
    assert_eq!(w.last_meta().await["recovery_codes_remaining"], 2);
    w.no_op(spend).await;

    // Only the failure that locks the factor is audited here.
    let fail = async || s.record_mfa_failure(id, &secret, T0).await;
    let audited = w.event_types().await.len();
    for failures in 1..=4 {
        assert_eq!(fail().await.unwrap(), Some((failures, None)));
    }
    assert_eq!(w.event_types().await.len(), audited);
    let locked = w.atomic(&["mfa.lockout"], fail).await;
    assert_eq!(locked, Some((5, Some(T0 + 30_000))));

    let fresh = recovery_codes(alice, 10);
    let regenerate = async || {
        s.replace_recovery_codes(id, &secret, &fresh, MfaFactor::Totp, T0)
            .await
    };
    assert!(
        w.atomic(&["mfa.recovery_codes_regenerated"], regenerate)
            .await
    );
    let disable = async || s.disable_user_mfa(id, &secret, MfaFactor::Totp, T0).await;
    assert!(w.atomic(&["mfa.disabled"], disable).await);
    w.no_op(disable).await;
    w.no_op(regenerate).await;

    enroll().await;
    let recover = async || s.disable_user_mfa_offline(id, T0 + 1).await;
    assert!(w.atomic(&["mfa.disabled_offline"], recover).await);
    let stored = s.get_user_by_id(id).await.unwrap().unwrap();
    assert!(!stored.require_strong_auth);
    let delete = async || s.delete_passkey(id, &key.id, T0).await;
    assert!(w.atomic(&["auth.passkey_deleted"], delete).await);
    w.no_op(delete).await;
}
