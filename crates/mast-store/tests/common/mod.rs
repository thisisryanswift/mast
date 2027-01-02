#![allow(dead_code)]

use std::path::PathBuf;

use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

pub const T0: i64 = 1_700_000_000_000;
/// Later than both `T0` and the real clock, which decisions also check.
pub const FAR_FUTURE: i64 = 4_000_000_000_000;

pub async fn store() -> SqliteStore {
    SqliteStore::connect_in_memory()
        .await
        .expect("in-memory store")
}

/// File-backed WAL database in the OS temp dir; removed on drop.
pub struct TempDb {
    pub path: PathBuf,
}

impl TempDb {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mast-store-test-{}.db", UserId::new()));
        Self { path }
    }

    pub fn url(&self) -> String {
        format!("sqlite://{}", self.path.display())
    }

    async fn connect(&self) -> SqliteConnection {
        SqliteConnection::connect(&self.url()).await.unwrap()
    }

    /// Runs a statement behind the Store's back.
    pub async fn sql(&self, statement: &str) {
        let mut conn = self.connect().await;
        sqlx::query(statement).execute(&mut conn).await.unwrap();
    }

    /// Makes every later insert into `table` fail, until [`Self::repair`].
    pub async fn break_inserts(&self, table: &str) {
        self.sql(&format!(
            "CREATE TRIGGER fault BEFORE INSERT ON {table} \
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END"
        ))
        .await;
    }

    /// Makes only Audit Events of this type fail, until [`Self::repair`].
    pub async fn break_event(&self, event_type: &str) {
        self.sql(&format!(
            "CREATE TRIGGER fault BEFORE INSERT ON audit_events \
             WHEN NEW.event_type = '{event_type}' \
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END"
        ))
        .await;
    }

    pub async fn repair(&self) {
        self.sql("DROP TRIGGER fault").await;
    }

    /// Every row of every table but the audit log, to tell whether anything changed.
    pub async fn rows(&self) -> Vec<String> {
        let mut conn = self.connect().await;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             AND name <> 'audit_events' ORDER BY name",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let mut rows = Vec::new();
        for table in tables {
            let columns: Vec<String> =
                sqlx::query_scalar("SELECT 'quote(\"' || name || '\")' FROM pragma_table_info(?)")
                    .bind(&table)
                    .fetch_all(&mut conn)
                    .await
                    .unwrap();
            let select = format!(
                "SELECT '{table}: ' || {} AS line FROM \"{table}\" ORDER BY line",
                columns.join(" || ', ' || ")
            );
            let lines: Vec<String> = sqlx::query_scalar(&select)
                .fetch_all(&mut conn)
                .await
                .unwrap();
            rows.extend(lines);
        }
        rows
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

pub fn user(username: &str) -> User {
    User {
        id: UserId::new(),
        username: username.to_string(),
        display_name: username.to_uppercase(),
        email: None,
        password_hash: Some("$argon2id$v=19$placeholder".to_string()),
        role: UserRole::Member,
        require_strong_auth: false,
        disabled_at: None,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn vault(owner: &UserId, slug: &str) -> Vault {
    Vault {
        id: VaultId::new(),
        owner_user_id: owner.clone(),
        slug: slug.to_string(),
        display_name: slug.to_string(),
        lock_policy: VaultLockPolicy::AutoUnlock,
        auto_lock_seconds: None,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn service(vault_id: &VaultId, slug: &str) -> Service {
    Service {
        id: ServiceId::new(),
        vault_id: vault_id.clone(),
        slug: slug.to_string(),
        display_name: slug.to_string(),
        service_kind: ServiceKind::McpRemote,
        upstream_url: Some("https://mcp.example.com/mcp".to_string()),
        mcp_transport: Some(McpTransport::Auto),
        auth_mode: AuthMode::Oauth21,
        config_json: "{}".to_string(),
        audit_redaction_mode: AuditRedactionMode::TruncatedScrubbed,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn agent(owner: &UserId, slug: &str) -> Agent {
    Agent {
        id: AgentId::new(),
        owner_user_id: owner.clone(),
        slug: slug.to_string(),
        display_name: slug.to_string(),
        description: String::new(),
        disabled_at: None,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn grant(agent_id: &AgentId, service_id: &ServiceId, by: &UserId) -> Grant {
    Grant {
        id: GrantId::new(),
        agent_id: agent_id.clone(),
        service_id: service_id.clone(),
        granted_by_user_id: by.clone(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 3,
        deny_cooldown_seconds: 300,
        expires_at: None,
        revoked_at: None,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn rule(
    grant_id: &GrantId,
    capability: &str,
    effect: PolicyEffect,
    priority: i64,
) -> PolicyRule {
    PolicyRule {
        id: PolicyRuleId::new(),
        grant_id: grant_id.clone(),
        capability: capability.to_string(),
        effect,
        approval_mode: ApprovalMode::Any,
        constraints_json: "{}".to_string(),
        priority,
        created_at: T0,
        updated_at: T0,
    }
}

pub fn approval(g: &Grant, approver: &UserId, call_hash: Vec<u8>) -> ApprovalRequest {
    ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: g.id.clone(),
        agent_id: g.agent_id.clone(),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
        service_id: g.service_id.clone(),
        approver_user_id: approver.clone(),
        capability: "delete_dns".to_string(),
        call_hash,
        sanitized_args_json: "{}".to_string(),
        full_args_enc: Some(SecretBytes::new(vec![5; 32])),
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: FAR_FUTURE,
        created_at: T0,
    }
}

/// Every request `approver` may decide, whatever its status.
pub async fn listed(
    s: &SqliteStore,
    approver: &UserId,
    status: Option<ApprovalStatus>,
) -> Vec<ApprovalSummary> {
    let filter = ApprovalListFilter {
        status,
        now_ms: T0,
        before: None,
        limit: 100,
    };
    s.list_approvals_for_approver(approver, &filter)
        .await
        .unwrap()
}

pub fn audit_event(reason: &str) -> NewAuditEvent {
    NewAuditEvent {
        id: AuditEventId::new(),
        occurred_at: T0,
        event_type: "mcp.tool_call".to_string(),
        actor_kind: ActorKind::Agent,
        actor_id: Some("agent-1".to_string()),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
        owner_user_id: None,
        vault_id: None,
        service_id: None,
        credential_id: None,
        capability: Some("list_zones".to_string()),
        decision: AuditDecision::Allow,
        reason: reason.to_string(),
        sanitized_meta_json: r#"{"k":"v"}"#.to_string(),
    }
}

/// Independently replays the chain the way `mast audit verify` will.
pub fn assert_valid_chain(events: &[AuditEvent]) {
    let mut prev = AUDIT_GENESIS_PREV_HASH.to_vec();
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.seq, i as i64 + 1, "seq must be contiguous from 1");
        assert_eq!(e.prev_hash, prev, "prev_hash link broken at seq {}", e.seq);
        let new = NewAuditEvent {
            id: e.id.clone(),
            occurred_at: e.occurred_at,
            event_type: e.event_type.clone(),
            actor_kind: e.actor_kind,
            actor_id: e.actor_id.clone(),
            agent_token_id: e.agent_token_id.clone(),
            agent_token_prefix: e.agent_token_prefix.clone(),
            agent_token_label: e.agent_token_label.clone(),
            owner_user_id: e.owner_user_id.clone(),
            vault_id: e.vault_id.clone(),
            service_id: e.service_id.clone(),
            credential_id: e.credential_id.clone(),
            capability: e.capability.clone(),
            decision: e.decision,
            reason: e.reason.clone(),
            sanitized_meta_json: e.sanitized_meta_json.clone(),
        };
        let expected = compute_audit_event_hash(e.seq, &prev, &new);
        assert_eq!(
            e.event_hash, expected,
            "event_hash mismatch at seq {}",
            e.seq
        );
        prev = e.event_hash.clone();
    }
}

/// User + Vault + Service + Agent + Grant chain owned by one user.
pub struct Fixture {
    pub user: User,
    pub vault: Vault,
    pub service: Service,
    pub agent: Agent,
    pub grant: Grant,
}

pub async fn fixture(s: &SqliteStore, username: &str) -> Fixture {
    let u = user(username);
    s.create_user(&u).await.unwrap();
    let v = vault(&u.id, "personal");
    s.create_vault(&v).await.unwrap();
    let svc = service(&v.id, "cloudflare");
    s.create_service(&svc).await.unwrap();
    let a = agent(&u.id, "workstation");
    s.create_agent(&a).await.unwrap();
    let g = grant(&a.id, &svc.id, &u.id);
    s.create_grant(&g).await.unwrap();
    Fixture {
        user: u,
        vault: v,
        service: svc,
        agent: a,
        grant: g,
    }
}

pub fn ttl_lease(approval: &ApprovalRequest) -> EphemeralLease {
    EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id.clone(),
        grant_id: approval.grant_id.clone(),
        capability: approval.capability.clone(),
        call_hash: None,
        remaining_uses: None,
        expires_at: T0 + 60_000,
        revoked_at: None,
        created_at: T0,
    }
}

/// Approves `request` on the fixture Service endpoint, with a Lease and one Audit Event.
pub fn approve(request: &ApprovalRequest, by: &UserId, now_ms: i64) -> ApprovalDecision {
    ApprovalDecision {
        approval_id: request.id.clone(),
        decided_by: by.clone(),
        outcome: ApprovalOutcome::Approved {
            reviewed: Box::new(ReviewedCall {
                capability: request.capability.clone(),
                call_hash: request.call_hash.clone(),
                full_args_enc: request
                    .full_args_enc
                    .clone()
                    .unwrap_or_else(|| SecretBytes::new(vec![])),
            }),
            scope: DecisionScope::Once,
            lease: Box::new(ttl_lease(request)),
            upstream_url: service(&VaultId::new(), "any").upstream_url,
            promoted_rule: None,
            expected_rules: None,
            approval_proof_enc: None,
            passkey_use: None,
        },
        audit_events: vec![audit_event("approved")],
        now_ms,
    }
}

pub fn deny(request: &ApprovalRequest, by: &UserId, now_ms: i64) -> ApprovalDecision {
    ApprovalDecision {
        approval_id: request.id.clone(),
        decided_by: by.clone(),
        outcome: ApprovalOutcome::Denied,
        audit_events: vec![audit_event("denied")],
        now_ms,
    }
}

pub async fn new_token(s: &SqliteStore, agent: &AgentId, expires_at: Option<i64>) -> AgentTokenId {
    let id = AgentTokenId::new();
    s.create_agent_token(&AgentToken {
        id: id.clone(),
        agent_id: agent.clone(),
        label: "claims".into(),
        token_prefix: id.to_string(),
        token_hash: id.as_str().as_bytes().to_vec(),
        expires_at,
        revoked_at: None,
        last_used_at: None,
        created_at: T0,
    })
    .await
    .unwrap();
    id
}

pub fn lease_ref(lease: &EphemeralLease) -> LeaseRef {
    LeaseRef {
        lease_id: lease.id.clone(),
        approval_id: lease.approval_request_id.clone(),
    }
}

/// Claims any Lease that covers the call, with a new token of the Agent.
pub async fn claim_any(
    s: &SqliteStore,
    grant: &Grant,
    capability: &str,
    call_hash: &[u8],
    now_ms: i64,
) -> Option<EphemeralLease> {
    let token_id = new_token(s, &grant.agent_id, None).await;
    // As of 0, so that only the claim checks the expiry.
    let leases = s.list_active_leases(&grant.id, capability, 0).await;
    let leases: Vec<_> = leases.unwrap().iter().map(lease_ref).collect();
    let service = s.get_service_by_id(&grant.service_id).await.unwrap();
    s.claim_lease(LeaseClaim {
        leases: &leases,
        token_id: &token_id,
        grant,
        service: &service.unwrap(),
        rules: &s.list_policy_rules(&grant.id).await.unwrap(),
        capability,
        call_hash,
        now_ms,
    })
    .await
    .unwrap()
}
