//! Whose tokens and Grants still count.

use mast_access::agent::{VerifiedAgent, active_grant, verify_token};
use mast_core::*;
use mast_crypto::generate_agent_token;
use mast_store::*;

async fn user(store: &SqliteStore, username: &str) -> User {
    let user = User {
        id: UserId::new(),
        username: username.into(),
        display_name: username.into(),
        email: None,
        password_hash: None,
        role: UserRole::Admin,
        require_strong_auth: false,
        disabled_at: None,
        created_at: 1,
        updated_at: 1,
    };
    store.create_user(&user).await.unwrap();
    user
}

#[tokio::test]
async fn an_agent_works_only_while_its_owner_is_enabled() {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    // The Vault and the Grant are the admin's, so that only the Agent depends on its owner.
    let (admin, owner) = (user(&store, "admin").await, user(&store, "owner").await);
    let vault = Vault {
        id: VaultId::new(),
        owner_user_id: admin.id.clone(),
        slug: "work".into(),
        display_name: "Work".into(),
        lock_policy: VaultLockPolicy::AutoUnlock,
        auto_lock_seconds: None,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: 1,
        updated_at: 1,
    };
    store.create_vault(&vault).await.unwrap();
    let service = Service {
        id: ServiceId::new(),
        vault_id: vault.id.clone(),
        slug: "api".into(),
        display_name: "API".into(),
        service_kind: ServiceKind::HttpUpstream,
        upstream_url: Some("https://api.example.com".into()),
        mcp_transport: None,
        auth_mode: AuthMode::None,
        config_json: "{}".into(),
        audit_redaction_mode: AuditRedactionMode::KeysOnly,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: 1,
        updated_at: 1,
    };
    store.create_service(&service).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        owner_user_id: owner.id.clone(),
        slug: "bot".into(),
        display_name: "Bot".into(),
        description: String::new(),
        disabled_at: None,
        created_at: 1,
        updated_at: 1,
    };
    store.create_agent(&agent).await.unwrap();
    let generated = generate_agent_token();
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: agent.id.clone(),
        label: "t".into(),
        token_prefix: generated.prefix.clone(),
        token_hash: generated.hash.clone(),
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        created_at: 1,
    };
    store.create_agent_token(&token).await.unwrap();
    let grant = Grant {
        id: GrantId::new(),
        agent_id: agent.id.clone(),
        service_id: service.id.clone(),
        granted_by_user_id: admin.id.clone(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 3,
        deny_cooldown_seconds: 0,
        revoked_at: None,
        expires_at: None,
        created_at: 1,
        updated_at: 1,
    };
    store.create_grant(&grant).await.unwrap();

    for disabled in [false, true, false] {
        let patch = AdminUserPatch {
            disabled: Some(disabled),
            ..Default::default()
        };
        let updated = store.admin_update_user(&owner.id, &admin.id, patch, now_ms());
        updated.await.unwrap();
        let verified = verify_token(&store, generated.plaintext.expose_secret(), now_ms()).await;
        match verified.unwrap() {
            Ok(VerifiedAgent { agent: found, .. }) => {
                assert!(!disabled);
                assert_eq!(found.id, agent.id);
            }
            Err(denial) => {
                assert!(disabled, "{denial:?}");
                assert_eq!(denial.reason, "agent owner disabled or missing");
                assert_eq!(denial.agent_id.as_ref(), Some(&agent.id));
            }
        }
        // What work that is already under way checks again.
        let grant = active_grant(&store, &agent, &vault, &service, now_ms()).await;
        assert_eq!(grant.unwrap().is_none(), disabled);
    }
}
