//! Every audited write is stored together with its Audit Event, or not at all: each of them runs
//! once while the audit log cannot be written, and once after that was repaired. And none of them
//! is made for a User who was disabled, demoted or removed since the caller checked.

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

    /// `write` has to be refused, changing nothing and leaving nothing in the audit log.
    async fn refused<T>(&self, what: &str, write: impl Future<Output = MastResult<T>>) {
        let (rows, audited) = (self.db.rows().await, self.event_types().await);
        match write.await {
            Err(MastError::Forbidden(_) | MastError::NotFound(_)) => {}
            Err(other) => panic!("{what}: {other:?}"),
            Ok(_) => panic!("{what}: not refused"),
        }
        assert!(self.db.rows().await == rows, "{what}: changed something");
        assert_eq!(self.event_types().await, audited, "{what}");
    }

    async fn join(&self, user: &User, role: VaultMemberRole) {
        let member = VaultMember {
            vault_id: self.f.vault.id.clone(),
            user_id: user.id.clone(),
            role,
            added_by_user_id: None,
            created_at: T0,
            updated_at: T0,
        };
        self.store.upsert_vault_member(&member).await.unwrap();
    }

    async fn disable(&self, user: &User) {
        self.db
            .sql(&format!(
                "UPDATE users SET disabled_at = 1 WHERE id = '{}'",
                user.id
            ))
            .await;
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

fn recovery_code(code: &UserMfaRecoveryCode) -> VerifiedCode {
    VerifiedCode::RecoveryCode {
        hash: code.code_hash.clone(),
    }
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
    let team = vault(alice, "team");
    let keys = [
        wrapper(&team.id, None, 1),
        wrapper(&team.id, Some(alice), 1),
    ];
    w.atomic(&["vault.created"], async || {
        s.create_vault_with_audit(&team, &keys).await
    })
    .await;
    assert_eq!(w.last_meta().await["member_pq_wrapped"], true);
    assert_eq!(s.list_vault_key_wrappers(&team.id).await.unwrap().len(), 2);
    let owner = s.get_vault_member(&team.id, alice).await.unwrap().unwrap();
    assert_eq!(owner.role, VaultMemberRole::Owner);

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
    w.atomic(&["vault.recovery_kit_exported"], async || {
        s.store_recovery_kit(&kit, alice, true).await
    })
    .await;
    // With `mast` on the server itself, which knows no User.
    let offline = wrapper(&f.vault.id, None, 1);
    w.atomic(&["mcp.tool_call"], async || {
        s.add_vault_key_wrapper_with_audit(&offline, audit_event("exported"))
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

/// A Vault without a wrapper of its current key could never be unlocked.
#[tokio::test]
async fn a_new_vault_needs_its_own_key_wrappers() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user.id);
    let team = vault(alice, "team");
    let (rows, good) = (w.db.rows().await, wrapper(&team.id, None, 1));
    for keys in [
        vec![],
        vec![good.clone(), wrapper(&w.f.vault.id, None, 1)],
        vec![good.clone(), wrapper(&team.id, None, 2)],
    ] {
        let refused = s.create_vault_with_audit(&team, &keys).await;
        assert!(
            matches!(refused, Err(MastError::Validation(_))),
            "{refused:?}"
        );
    }
    let taken = vault(alice, &w.f.vault.slug);
    let keys = [wrapper(&taken.id, None, 1)];
    let refused = s.create_vault_with_audit(&taken, &keys).await;
    assert!(
        matches!(refused, Err(MastError::Conflict(_))),
        "{refused:?}"
    );
    assert!(w.db.rows().await == rows);
    assert!(w.event_types().await.is_empty());
}

#[tokio::test]
async fn initial_setup_is_atomic_and_happens_once() {
    let w = World::new().await;
    let s = &w.store;
    let admin = User {
        role: UserRole::Admin,
        ..user("root")
    };
    let home = vault(&admin.id, "personal");
    let key = wrapper(&home.id, None, 1);
    let setup = async || s.bootstrap_initial_admin(&admin, &home, &key).await;
    let rows = w.db.rows().await;
    let late = setup().await;
    assert!(matches!(late, Err(MastError::Conflict(_))), "{late:?}");
    assert!(w.db.rows().await == rows);
    assert!(w.event_types().await.is_empty());

    s.delete_vault(&w.f.vault.id).await.unwrap();
    s.delete_agent(&w.f.agent.id).await.unwrap();
    w.db.sql("DELETE FROM users").await;
    w.atomic(&["auth.setup"], setup).await;
    assert_eq!(w.last_meta().await["default_vault"], "personal");
    assert_eq!(s.count_users().await.unwrap(), 1);
    assert_eq!(s.list_vault_key_wrappers(&home.id).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_several_initial_setups_at_once_one_succeeds() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let setups: Vec<_> = (0..8)
        .map(|n| {
            let s = s.clone();
            tokio::spawn(async move {
                let admin = User {
                    role: UserRole::Admin,
                    ..user(&format!("root-{n}"))
                };
                let home = vault(&admin.id, "personal");
                let key = wrapper(&home.id, None, 1);
                s.bootstrap_initial_admin(&admin, &home, &key).await
            })
        })
        .collect();
    let mut won = 0;
    for setup in setups {
        match setup.await.unwrap() {
            Ok(()) => won += 1,
            Err(MastError::Conflict(_)) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(won, 1);
    assert_eq!(s.count_users().await.unwrap(), 1);
    let events = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn a_first_pq_keypair_is_atomic() {
    let w = World::new().await;
    let s = &w.store;
    let key = |user: &User| UserPqKey {
        user_id: user.id.clone(),
        key_version: 1,
        suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
        public_key: "pub".into(),
        kdf_params_json: "{}".into(),
        encrypted_secret_key: vec![1; 8],
        created_at: T0,
        updated_at: T0,
    };
    let alices = key(&w.f.user);
    let insert = async || s.insert_user_pq_key_if_absent(&alices).await;
    assert!(w.atomic(&["auth.pq_key_created"], insert).await);
    // They have one now, which neither changes nor is audited again.
    w.no_op(insert).await;
    w.disable(&w.bob).await;
    let bobs = key(&w.bob);
    w.no_op(async || s.insert_user_pq_key_if_absent(&bobs).await)
        .await;
}

#[tokio::test]
async fn admin_changes_of_users_are_atomic_and_check_the_actors_current_role() {
    let w = World::new().await;
    let (s, alice, bob) = (&w.store, &w.f.user.id, &w.bob.id);
    let admins = ["root", "other"].map(|name| User {
        role: UserRole::Admin,
        ..user(name)
    });
    for admin in &admins {
        s.create_user(admin).await.unwrap();
    }
    let [root, other] = admins.each_ref().map(|admin| &admin.id);
    let secret = UserTotp {
        user_id: bob.clone(),
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        secret_enc: vec![7; 40],
        enabled: false,
        last_used_step: None,
        setup_session_id: None,
        failed_attempts: 0,
        locked_until: None,
        created_at: T0,
        enabled_at: None,
    };
    s.upsert_pending_totp(&secret).await.unwrap();
    let disabled = |disabled| AdminUserPatch {
        disabled: Some(disabled),
        ..Default::default()
    };
    let role = |role| AdminUserPatch {
        role: Some(role),
        ..Default::default()
    };
    let renamed = || AdminUserPatch {
        display_name: Some("Renamed".into()),
        ..Default::default()
    };
    // With a session, so that a failure has to bring that back, too.
    s.create_session(&session(&w.bob, "password"))
        .await
        .unwrap();
    w.atomic(&["user.updated"], async || {
        s.admin_update_user(bob, root, disabled(true), T0 + 1).await
    })
    .await;
    w.atomic(&["user.updated"], async || {
        s.admin_update_user(bob, root, disabled(false), T0 + 2)
            .await
    })
    .await;
    s.create_session(&session(&w.bob, "password"))
        .await
        .unwrap();
    let (_, changed) = w
        .atomic(&["mfa.reset_by_admin"], async || {
            s.admin_reset_user_mfa(bob, root, T0 + 3).await
        })
        .await;
    assert!(changed);

    let refused = async |what: &str, actor: &UserId| {
        for patch in [disabled(true), role(UserRole::Admin), renamed()] {
            let update = s.admin_update_user(bob, actor, patch, T0 + 4);
            w.refused(what, update).await;
        }
        let reset = s.admin_reset_user_mfa(bob, actor, T0 + 4);
        w.refused(what, reset).await;
    };
    refused("member", alice).await;
    refused("unknown", &UserId::new()).await;
    // Everyone edits their own profile, and nobody raises their own role.
    let own = async |actor: &UserId, patch| s.admin_update_user(actor, actor, patch, T0 + 5).await;
    w.atomic(&["user.updated"], async || own(alice, renamed()).await)
        .await;
    w.refused("own role", own(alice, role(UserRole::Admin)))
        .await;
    w.refused("own state", own(alice, disabled(false))).await;
    // Neither does an admin who was demoted or disabled since the caller checked.
    s.admin_update_user(root, other, role(UserRole::Member), T0 + 6)
        .await
        .unwrap();
    refused("demoted", root).await;
    w.db.sql("UPDATE users SET role = 'admin', disabled_at = 1 WHERE username = 'root'")
        .await;
    refused("disabled", root).await;
    w.refused("disabled", own(root, renamed())).await;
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
    let bundle = bundle(&f.user);
    let services = [bundled(&bundle, &f.service)];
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
    let s = &w.store;
    let admin = User {
        role: UserRole::Admin,
        ..user("root")
    };
    s.create_user(&admin).await.unwrap();
    let root = &admin.id;
    let invite = |token: u8| UserInvite {
        id: UserInviteId::new(),
        email: Some("carol@example.com".into()),
        role: UserRole::Admin,
        token_hash: vec![token; 32],
        created_by_user_id: root.clone(),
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
    let delete = async || s.delete_invite(&withdrawn.id, root, T0).await;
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

    let (stored, new) = (invite(3), invite(4));
    s.create_invite(&stored).await.unwrap();
    for (what, change) in [
        ("demoted", "UPDATE users SET role = 'member'"),
        (
            "disabled",
            "UPDATE users SET role = 'admin', disabled_at = 1",
        ),
    ] {
        w.db.sql(change).await;
        w.refused(what, s.create_invite(&new)).await;
        w.refused(what, s.delete_invite(&stored.id, root, T0)).await;
    }
}

#[tokio::test]
async fn login_and_step_up_writes_are_atomic() {
    let w = World::new().await;
    let (s, alice) = (&w.store, &w.f.user);
    // First-time OIDC email linking requires the enabled User's current email to match.
    let sso = session(alice, "oidc");
    let link = |user: &User, subject: &str, email: Option<&str>| OidcIdentity {
        id: OidcIdentityId::new(),
        user_id: user.id.clone(),
        provider_id: "https://idp.example.com".into(),
        subject: subject.into(),
        email: email.map(str::to_owned),
        created_at: T0,
    };
    let unmatched = link(alice, "sub-no-email", Some("alice@example.com"));
    assert!(matches!(
        s.create_oidc_session(&sso, Some(&unmatched), audit_event("login"))
            .await,
        Err(MastError::Conflict(_))
    ));
    assert!(
        s.get_oidc_identity(&unmatched.provider_id, "sub-no-email")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.get_session_by_hash(&sso.token_hash, T0)
            .await
            .unwrap()
            .is_none()
    );
    assert!(w.event_types().await.is_empty());

    w.db.sql("UPDATE users SET email = 'Alice@Example.com' WHERE id = (SELECT id FROM users ORDER BY rowid LIMIT 1)")
        .await;
    let first = link(alice, "sub-1", Some("alice@example.com"));
    w.atomic(&["mcp.tool_call"], async || {
        s.create_oidc_session(&sso, Some(&first), audit_event("login"))
            .await
    })
    .await;
    let stored = s.get_oidc_identity(&first.provider_id, "sub-1").await;
    assert_eq!(stored.unwrap().unwrap().user_id, alice.id);

    // Changing the email before linking another subject must refuse without persisting link or session.
    w.db.sql("UPDATE users SET email = 'other@example.com' WHERE id = (SELECT id FROM users ORDER BY rowid LIMIT 1)")
        .await;
    let stale_sso = session(alice, "oidc");
    let stale_link = link(alice, "sub-stale", Some("alice@example.com"));
    let before_events = w.event_types().await;
    assert!(matches!(
        s.create_oidc_session(&stale_sso, Some(&stale_link), audit_event("login"))
            .await,
        Err(MastError::Conflict(_))
    ));
    assert!(
        s.get_oidc_identity(&stale_link.provider_id, "sub-stale")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.get_session_by_hash(&stale_sso.token_hash, T0)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(w.event_types().await, before_events);

    // Subject already belongs to alice, even if bob now holds the matching email.
    w.db.sql("UPDATE users SET email = 'alice@example.com' WHERE id != (SELECT id FROM users ORDER BY rowid LIMIT 1)")
        .await;
    let (late, other) = (
        session(&w.bob, "oidc"),
        link(&w.bob, "sub-1", Some("alice@example.com")),
    );
    let taken = s.create_oidc_session(&late, Some(&other), audit_event("login"));
    assert!(matches!(taken.await, Err(MastError::Conflict(_))));
    let foreign = s.create_oidc_session(&late, Some(&first), audit_event("login"));
    assert!(matches!(foreign.await, Err(MastError::Validation(_))));
    let sessionless = s.get_session_by_hash(&late.token_hash, T0).await;
    assert!(sessionless.unwrap().is_none());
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

    // A TOTP code is used up by the login or step-up it is for, and only if that is stored.
    let login = |code, token: u8| {
        let proof = LoginProof::Code {
            password_hash: alice.password_hash.as_deref().unwrap(),
            totp_secret_enc: &secret,
            code,
        };
        let session = UserSession {
            token_hash: vec![token; 64],
            ..session(alice, "totp")
        };
        (session, proof)
    };
    let used_step = async || {
        let totp = s.get_user_totp(id).await.unwrap().unwrap();
        totp.last_used_step
    };
    let second_step = VerifiedCode::Totp { step: 2 };
    let (created, proof) = login(&second_step, 1);
    let log_in = async || {
        let events = vec![audit_event("login")];
        s.create_session_with_proof(&created, &proof, events).await
    };
    assert!(w.atomic(&["mcp.tool_call"], log_in).await);
    assert_eq!(used_step().await, Some(2));
    let (replay, proof) = login(&second_step, 2);
    w.no_op(async || {
        let events = vec![audit_event("login")];
        s.create_session_with_proof(&replay, &proof, events).await
    })
    .await;
    let step_up = async || s.step_up_with_totp(&keep, &secret, 3, T0 + 1).await;
    assert!(w.atomic(&["auth.step_up"], step_up).await);
    assert_eq!(used_step().await, Some(3));
    w.no_op(step_up).await;
    w.no_op(async || s.step_up_with_totp(&keep, &secret, 4, FAR_FUTURE).await)
        .await;

    let fail = async || {
        s.record_mfa_failure(id, &secret, audit_event("wrong code"), T0)
            .await
    };
    for failures in 1..=4 {
        let failed = w.atomic(&["mcp.tool_call"], fail).await;
        assert_eq!(failed, Some((failures, None)));
    }
    let locked = w.atomic(&["mcp.tool_call", "mfa.lockout"], fail).await;
    assert_eq!(locked, Some((5, Some(T0 + 30_000))));
    // The refusal is on record even if the enrollment is gone.
    let audited = w.event_types().await.len();
    let gone = s.record_mfa_failure(id, &[9], audit_event("wrong code"), T0);
    assert_eq!(gone.await.unwrap(), None);
    assert_eq!(w.event_types().await.len(), audited + 1);

    let fresh = recovery_codes(alice, 10);
    let fourth_step = VerifiedCode::Totp { step: 4 };
    let regenerate = async || {
        s.replace_recovery_codes(id, &secret, &fresh, &fourth_step, T0)
            .await
    };
    assert!(
        w.atomic(&["mfa.recovery_codes_regenerated"], regenerate)
            .await
    );
    assert_eq!(w.last_meta().await["verified_by"], "totp");
    w.no_op(async || s.disable_user_mfa(id, &secret, &fourth_step, T0).await)
        .await;
    let recovery = recovery_code(&fresh[0]);
    let disable = async || s.disable_user_mfa(id, &secret, &recovery, T0).await;
    let events = ["mfa.recovery_code_used", "mfa.disabled"];
    assert!(w.atomic(&events, disable).await);
    assert_eq!(w.last_meta().await["verified_by"], "recovery_code");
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

#[tokio::test]
async fn an_approval_request_and_the_use_of_its_lease_are_atomic() {
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let request = approval(&f.grant, &f.user.id, vec![1; 64]);
    let url = f.service.upstream_url.as_deref();
    w.atomic(&["mcp.tool_call"], async || {
        s.create_approval_request_with_audit(&request, url, audit_event("requested"))
            .await
    })
    .await;

    let mut decision = approve(&request, &f.user.id, T0);
    let ApprovalOutcome::Approved { lease, .. } = &mut decision.outcome else {
        unreachable!();
    };
    lease.remaining_uses = Some(2);
    lease.expires_at = FAR_FUTURE;
    let leases = [lease_ref(lease)];
    s.decide_approval_request(decision).await.unwrap().unwrap();
    let token_id = new_token(s, &f.agent.id, None).await;
    let claim = async || {
        let claim = LeaseClaim {
            leases: &leases,
            token_id: &token_id,
            grant: &f.grant,
            service: &f.service,
            rules: &[],
            capability: &request.capability,
            call_hash: &request.call_hash,
            now_ms: T0,
        };
        let allowed = |lease: &EphemeralLease| audit_event(lease.id.as_str());
        s.claim_lease_with_audit(claim, &allowed).await
    };
    let status = async || {
        let stored = s.get_approval_request(&request.id).await.unwrap().unwrap();
        (stored.status, stored.consumed_at.is_some())
    };
    // The event is about the Lease that was claimed. Only its last use consumes the request.
    for (left, expected) in [
        (1, (ApprovalStatus::Approved, false)),
        (0, (ApprovalStatus::Consumed, true)),
    ] {
        let claimed = w.atomic(&["mcp.tool_call"], claim).await.unwrap();
        assert_eq!(claimed.lease.remaining_uses, Some(left));
        let events = s.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(events.last().unwrap().reason, claimed.lease.id.as_str());
        assert_eq!(status().await, expected);
    }
    w.no_op(async || claim().await.map(|lease| lease.is_some()))
        .await;
}

fn tokens(service: &Service, ciphertext: u8) -> Credential {
    Credential {
        id: CredentialId::new(),
        vault_id: service.vault_id.clone(),
        service_id: service.id.clone(),
        credential_kind: CredentialKind::Oauth21Tokens,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: vec![1; 72],
        ciphertext: vec![ciphertext; 64],
        expires_at: None,
        created_at: T0,
        updated_at: T0,
    }
}

#[tokio::test]
async fn a_connected_credential_and_a_synced_catalog_are_atomic() {
    let w = World::new().await;
    let (s, f, alice) = (&w.store, &w.f, &w.f.user.id);
    let url = f.service.upstream_url.as_deref();
    let connected = |stored: &Credential| audit_event(stored.id.as_str());
    let first = tokens(&f.service, 1);
    for ciphertext in [1, 2] {
        let credential = tokens(&f.service, ciphertext);
        let credential = if ciphertext == 1 { &first } else { &credential };
        let stored = w
            .atomic(&["mcp.tool_call"], async || {
                s.upsert_credential_with_audit(credential, url, alice, &connected)
                    .await
            })
            .await;
        // A replaced Credential keeps its ID, and the event names that one.
        assert_eq!(stored.id, first.id);
        let events = s.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(events.last().unwrap().reason, first.id.as_str());
    }

    let sync = async || {
        let event = audit_event("synced");
        s.update_service_discovered_tools_with_audit(&f.service, Some("[]"), T0, alice, event)
            .await
    };
    w.atomic(&["mcp.tool_call"], sync).await;
    // Another sync finished since this one read the Service.
    let audited = w.event_types().await.len();
    assert!(matches!(sync().await, Err(MastError::Conflict(_))));
    assert_eq!(w.event_types().await.len(), audited);
}

/// Everything only an `owner` may do.
async fn owner_writes(w: &World, what: &str, actor: &UserId) {
    let (s, vault) = (&w.store, &w.f.vault);
    let what = |write: &str| format!("{what}: {write}");
    w.refused(&what("settings"), s.update_vault_with_audit(vault, actor))
        .await;
    w.refused(
        &what("deletion"),
        s.delete_vault_with_audit(&vault.id, actor, T0),
    )
    .await;
    let kit = wrapper(&vault.id, None, 1);
    w.refused(&what("kit"), s.store_recovery_kit(&kit, actor, true))
        .await;
    let next = [wrapper(&vault.id, None, 2)];
    w.refused(
        &what("rotation"),
        s.rotate_vault_key_atomic(&vault.id, 2, &next, &[], actor, T0),
    )
    .await;
    let carol = user("carol");
    s.create_user(&carol).await.ok();
    let carol = s.get_user_by_username("carol").await.unwrap().unwrap().id;
    let member = VaultMember {
        vault_id: vault.id.clone(),
        user_id: carol,
        role: VaultMemberRole::Member,
        added_by_user_id: None,
        created_at: T0,
        updated_at: T0,
    };
    w.refused(&what("addition"), s.add_vault_member(&member, None, actor))
        .await;
    let (bob, role) = (&w.bob.id, VaultMemberRole::Owner);
    w.refused(
        &what("role"),
        s.change_vault_member_role(&vault.id, bob, role, actor, T0),
    )
    .await;
    w.refused(
        &what("removal"),
        s.remove_vault_member_with_audit(&vault.id, bob, actor, T0),
    )
    .await;
}

/// Everything an `editor` may do, too.
async fn editor_writes(w: &World, what: &str, actor: &UserId) {
    let (s, f) = (&w.store, &w.f);
    let what = |write: &str| format!("{what}: {write}");
    w.refused(
        &what("Service"),
        s.delete_service_with_audit(&f.service.id, actor, T0),
    )
    .await;
    w.refused(
        &what("Grant"),
        s.delete_grant_with_audit(&f.grant.id, actor, T0),
    )
    .await;
    let vaults = [f.vault.id.clone()];
    w.refused(
        &what("Panic Lock"),
        s.revoke_leases_for_panic_lock(&vaults, &vaults, actor, T0),
    )
    .await;
    let url = f.service.upstream_url.as_deref();
    let (credential, event) = (tokens(&f.service, 1), |_: &Credential| audit_event("x"));
    w.refused(
        &what("Credential"),
        s.upsert_credential_with_audit(&credential, url, actor, &event),
    )
    .await;
    let synced = audit_event("synced");
    w.refused(
        &what("catalog"),
        s.update_service_discovered_tools_with_audit(&f.service, None, T0, actor, synced),
    )
    .await;
}

#[tokio::test]
async fn vault_writes_check_the_actors_current_role() {
    let w = World::new().await;
    owner_writes(&w, "stranger", &w.bob.id).await;
    editor_writes(&w, "stranger", &w.bob.id).await;
    w.join(&w.bob, VaultMemberRole::Member).await;
    owner_writes(&w, "member", &w.bob.id).await;
    editor_writes(&w, "member", &w.bob.id).await;
    w.join(&w.bob, VaultMemberRole::Editor).await;
    owner_writes(&w, "editor", &w.bob.id).await;
    let id = &w.f.user;
    w.disable(id).await;
    owner_writes(&w, "disabled owner", &id.id).await;
    editor_writes(&w, "disabled owner", &id.id).await;
    // What an editor may do still works for the one who is enabled.
    let s = &w.store;
    let deleted = s
        .delete_grant_with_audit(&w.f.grant.id, &w.bob.id, T0)
        .await;
    assert!(deleted.unwrap());
    let deleted = s.delete_service_with_audit(&w.f.service.id, &w.bob.id, T0);
    assert!(deleted.await.unwrap());
}

#[tokio::test]
async fn a_member_deletes_only_grants_they_made_for_their_own_agents() {
    let w = World::new().await;
    let (s, bob) = (&w.store, &w.bob.id);
    w.join(&w.bob, VaultMemberRole::Member).await;
    let agent = agent(bob, "laptop");
    s.create_agent(&agent).await.unwrap();
    let by_owner = grant(&agent.id, &w.f.service.id, &w.f.user.id);
    s.create_grant(&by_owner).await.unwrap();
    let delete = s.delete_grant_with_audit(&by_owner.id, bob, T0);
    w.refused("made by the owner", delete).await;
    s.delete_grant(&by_owner.id).await.unwrap();
    let own = grant(&agent.id, &w.f.service.id, bob);
    s.create_grant(&own).await.unwrap();
    let deleted = s.delete_grant_with_audit(&own.id, bob, T0).await;
    assert!(deleted.unwrap());
}

fn bundle(owner: &User) -> Bundle {
    Bundle {
        id: BundleId::new(),
        owner_user_id: owner.id.clone(),
        slug: "daily".into(),
        display_name: "Daily".into(),
        description: String::new(),
        created_at: T0,
        updated_at: T0,
    }
}

fn bundled(bundle: &Bundle, service: &Service) -> BundleService {
    BundleService {
        id: BundleServiceId::new(),
        bundle_id: bundle.id.clone(),
        service_id: service.id.clone(),
        tool_prefix: "cf".into(),
        position: 0,
        created_at: T0,
    }
}

#[tokio::test]
async fn nobody_changes_what_another_user_owns() {
    let w = World::new().await;
    let (s, f, bob) = (&w.store, &w.f, &w.bob.id);
    let agent = &f.agent;
    let token_id = new_token(s, &agent.id, None).await;
    let token = s.get_agent_token_by_id(&token_id).await.unwrap().unwrap();
    let new_agent = common::agent(&f.user.id, "laptop");
    let create = s.create_agent_with_audit(&new_agent, bob);
    w.refused("Agent", create).await;
    let patch = AgentPatch::default();
    let update = s.update_agent(&agent.id, bob, patch, T0);
    w.refused("Agent update", update).await;
    let second = AgentToken {
        id: AgentTokenId::new(),
        token_prefix: "mast_second".into(),
        token_hash: vec![9; 32],
        ..token
    };
    let mint = s.create_agent_token_with_audit(&second, bob);
    w.refused("token", mint).await;
    w.no_op(async || s.revoke_agent_token_with_audit(&token_id, bob, T0).await)
        .await;
    w.no_op(async || s.delete_agent_with_audit(&agent.id, bob, T0).await)
        .await;

    // Nor puts Services of a Vault they are no member of into a Bundle.
    let own = bundle(&w.bob);
    let services = [bundled(&own, &f.service)];
    let create = s.create_bundle_with_audit(&own, &services);
    w.refused("Bundle", create).await;
    s.create_bundle(&own, &[]).await.unwrap();
    let update = s.update_bundle(&own, Some(&services));
    w.refused("Bundle update", update).await;
    let stolen = Bundle {
        owner_user_id: f.user.id.clone(),
        ..own
    };
    w.refused("Bundle of another", s.update_bundle(&stolen, None))
        .await;

    // Nor lets a client act as an Agent of someone else.
    let registered = client(InboundOAuthClientKind::Dcr);
    s.create_inbound_oauth_client(&registered).await.unwrap();
    let consent = InboundOAuthCode {
        user_id: bob.clone(),
        ..code(f, &registered.client_id)
    };
    w.refused("consent", s.create_inbound_oauth_code(&consent))
        .await;
}

#[tokio::test]
async fn a_disabled_user_changes_nothing_of_their_own() {
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let (alice, id) = (&f.user, &f.user.id);
    // Everything a write below could succeed with.
    let token_id = new_token(s, &f.agent.id, None).await;
    let token = s.get_agent_token_by_id(&token_id).await.unwrap().unwrap();
    let own = bundle(alice);
    s.create_bundle(&own, &[]).await.unwrap();
    let registered = client(InboundOAuthClientKind::Dcr);
    s.create_inbound_oauth_client(&registered).await.unwrap();
    let key = passkey(alice);
    s.create_passkey(&key).await.unwrap();
    let keep = session(alice, "passkey");
    s.create_session(&keep).await.unwrap();
    let secret = vec![7; 40];
    let pending = |secret: &[u8]| UserTotp {
        user_id: id.clone(),
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        secret_enc: secret.to_vec(),
        enabled: false,
        last_used_step: None,
        setup_session_id: Some(keep.id.clone()),
        failed_attempts: 0,
        locked_until: None,
        created_at: T0,
        enabled_at: None,
    };
    s.upsert_pending_totp(&pending(&secret)).await.unwrap();
    let codes = recovery_codes(alice, 1);
    let enable = async |session: &SessionId, now| {
        s.enable_user_totp_and_replace_recovery_codes(id, &secret, 1, &codes, session, T0, now)
            .await
    };
    // Enrollment is confirmed in a live session of the User, which it steps up.
    w.no_op(async || enable(&SessionId::new(), T0).await).await;
    w.no_op(async || enable(&keep.id, FAR_FUTURE).await).await;
    w.disable(alice).await;
    w.refused("enrollment", enable(&keep.id, T0)).await;
    w.db.sql("UPDATE user_totp SET enabled = 1").await;

    let team = vault(id, "team");
    let keys = [wrapper(&team.id, None, 1)];
    w.refused("Vault", s.create_vault_with_audit(&team, &keys))
        .await;
    let new_agent = agent(id, "laptop");
    w.refused("Agent", s.create_agent_with_audit(&new_agent, id))
        .await;
    let update = s.update_agent(&f.agent.id, id, AgentPatch::default(), T0);
    w.refused("Agent update", update).await;
    let delete = s.delete_agent_with_audit(&f.agent.id, id, T0);
    w.refused("Agent deletion", delete).await;
    let second = AgentToken {
        id: AgentTokenId::new(),
        token_prefix: "mast_second".into(),
        token_hash: vec![9; 32],
        ..token
    };
    w.refused("token", s.create_agent_token_with_audit(&second, id))
        .await;
    let revoke = s.revoke_agent_token_with_audit(&token_id, id, T0);
    w.refused("revocation", revoke).await;

    let another = Bundle {
        slug: "other".into(),
        ..bundle(alice)
    };
    w.refused("Bundle", s.create_bundle_with_audit(&another, &[]))
        .await;
    w.refused("Bundle update", s.update_bundle(&own, None))
        .await;
    w.refused("Bundle deletion", s.delete_bundle(&own.id, T0))
        .await;
    let consent = code(f, &registered.client_id);
    w.refused("consent", s.create_inbound_oauth_code(&consent))
        .await;
    let consent = code(f, "https://editor.example.com/client.json");
    w.refused(
        "document consent",
        s.create_inbound_oauth_document_code(&consent),
    )
    .await;

    let second = UserPasskey {
        credential_id: vec![2; 16],
        ..passkey(alice)
    };
    w.refused("Passkey", s.create_passkey(&second)).await;
    w.refused("Passkey deletion", s.delete_passkey(id, &key.id, T0))
        .await;
    let policy = s.set_user_require_strong_auth(id, true, None, T0);
    w.refused("policy", policy).await;
    let sso = session(alice, "oidc");
    let login = s.create_oidc_session(&sso, None, audit_event("login"));
    w.refused("SSO login", login).await;
    let step_up = s.step_up_with_totp(&keep, &secret, 9, T0);
    w.refused("step-up", step_up).await;
    let recovery = recovery_code(&codes[0]);
    let replace = s.replace_recovery_codes(id, &secret, &codes, &recovery, T0);
    w.refused("new recovery codes", replace).await;
    let disable = s.disable_user_mfa(id, &secret, &recovery, T0);
    w.refused("disabling TOTP", disable).await;
    // Recovery on the server itself does not depend on that.
    assert!(s.disable_user_mfa_offline(id, T0).await.unwrap());
}

/// Otherwise a User could lose their last recovery code and get nothing for it.
#[tokio::test]
async fn a_recovery_code_is_spent_only_together_with_what_it_was_given_for() {
    for last_event in [
        "mfa.recovery_codes_regenerated",
        "mfa.disabled",
        // Stands for the login.
        "mcp.tool_call",
    ] {
        let w = World::new().await;
        let (s, alice) = (&w.store, &w.f.user);
        let id = &alice.id;
        let secret = vec![7; 40];
        let keep = session(alice, "password");
        s.create_session(&keep).await.unwrap();
        let pending = UserTotp {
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
        };
        s.upsert_pending_totp(&pending).await.unwrap();
        let only = recovery_codes(alice, 1).split_off(2);
        let enabled =
            s.enable_user_totp_and_replace_recovery_codes(id, &secret, 1, &only, &keep.id, T0, T0);
        assert!(enabled.await.unwrap());
        // A failed attempt, which spending the code would forget.
        let failed = s.record_mfa_failure(id, &secret, audit_event("wrong code"), T0);
        assert_eq!(failed.await.unwrap(), Some((1, None)));

        let code = recovery_code(&only[0]);
        let fresh = recovery_codes(alice, 10);
        let login = session(alice, "recovery_code");
        let write = async || match last_event {
            "mfa.recovery_codes_regenerated" => {
                s.replace_recovery_codes(id, &secret, &fresh, &code, T0)
                    .await
            }
            "mfa.disabled" => s.disable_user_mfa(id, &secret, &code, T0).await,
            _ => {
                let proof = LoginProof::Code {
                    password_hash: alice.password_hash.as_deref().unwrap(),
                    totp_secret_enc: &secret,
                    code: &code,
                };
                let events = vec![audit_event("login")];
                s.create_session_with_proof(&login, &proof, events).await
            }
        };
        let (rows, audited) = (w.db.rows().await, w.event_types().await);
        // The event about the code can be stored, and only the last one cannot.
        w.db.break_event(last_event).await;
        let error = write().await.unwrap_err();
        assert!(error.to_string().contains("injected fault"), "{error:?}");
        w.db.repair().await;
        assert!(w.db.rows().await == rows, "{last_event}: not rolled back");
        assert_eq!(w.event_types().await, audited, "{last_event}");
        let unused = s.has_unused_recovery_code(id, &only[0].code_hash).await;
        assert!(unused.unwrap(), "{last_event}");
        assert_eq!(s.count_unused_recovery_codes(id).await.unwrap(), 1);

        // So the same code still works, once.
        let events = ["mfa.recovery_code_used", last_event];
        assert!(w.atomic(&events, write).await);
        let unused = s.has_unused_recovery_code(id, &only[0].code_hash).await;
        assert!(!unused.unwrap(), "{last_event}");
        if last_event != "mcp.tool_call" {
            w.no_op(write).await;
        } else {
            let again = session(alice, "recovery_code");
            let proof = LoginProof::Code {
                password_hash: alice.password_hash.as_deref().unwrap(),
                totp_secret_enc: &secret,
                code: &code,
            };
            w.no_op(async || s.create_session_with_proof(&again, &proof, vec![]).await)
                .await;
        }
    }
}

#[tokio::test]
async fn nobody_is_asked_about_a_call_the_agent_may_not_make_anymore() {
    for (what, change) in [
        ("Agent disabled", "UPDATE agents SET disabled_at = 1"),
        (
            "owner and granter disabled",
            "UPDATE users SET disabled_at = 1",
        ),
        ("Service disabled", "UPDATE services SET enabled = 0"),
        ("Grant revoked", "UPDATE grants SET revoked_at = 1"),
        ("Grant expired", "UPDATE grants SET expires_at = 1"),
        ("granter removed", "DELETE FROM vault_members"),
    ] {
        let w = World::new().await;
        let (s, f) = (&w.store, &w.f);
        let request = approval(&f.grant, &f.user.id, vec![1; 64]);
        let url = f.service.upstream_url.as_deref();
        w.db.sql(change).await;
        let event = audit_event("requested");
        let create = s.create_approval_request_with_audit(&request, url, event);
        w.refused(what, create).await;
        let pending = s.count_pending_approvals_for_grant(&f.grant.id, T0).await;
        assert_eq!(pending.unwrap(), 0, "{what}");
    }

    // The Grant has to be between this Agent and this Service.
    let w = World::new().await;
    let (s, f) = (&w.store, &w.f);
    let url = f.service.upstream_url.as_deref();
    let other_agent = agent(&f.user.id, "laptop");
    s.create_agent(&other_agent).await.unwrap();
    let other_service = service(&f.vault.id, "github");
    s.create_service(&other_service).await.unwrap();
    let request = approval(&f.grant, &f.user.id, vec![1; 64]);
    for mismatched in [
        ApprovalRequest {
            agent_id: other_agent.id.clone(),
            ..request.clone()
        },
        ApprovalRequest {
            service_id: other_service.id.clone(),
            ..request.clone()
        },
    ] {
        let event = audit_event("requested");
        let create = s.create_approval_request_with_audit(&mismatched, url, event);
        w.refused("other Grant", create).await;
    }
    // A Service that moved still is a conflict, which a retry can resolve.
    let event = audit_event("requested");
    let moved = s.create_approval_request_with_audit(&request, Some("https://old.example/"), event);
    assert!(matches!(moved.await, Err(MastError::Conflict(_))));
    assert!(w.event_types().await.is_empty());
}
