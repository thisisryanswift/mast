#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use futures::StreamExt;
use http::StatusCode;
use mast_access::credential::CredentialSlots;
use mast_core::*;
use mast_crypto::{VaultKeyRing, generate_agent_token};
use mast_egress::EgressClientPool;
use mast_mcp::*;
use mast_store::*;
use serde_json::Value;
use tokio::sync::Mutex;

/// What a gateway shares with the rest of MAST, wired as the server does it.
pub struct Wiring {
    pub store: Arc<SqliteStore>,
    pub keyring: Arc<VaultKeyRing>,
    pub slots: Arc<CredentialSlots<SqliteStore>>,
    pub client: Arc<UpstreamOAuthClient>,
    pub oauth: Arc<OAuthConnections<SqliteStore>>,
    pub egress: Arc<EgressClientPool>,
}

impl Wiring {
    pub fn new(store: &Arc<SqliteStore>, keyring: &Arc<VaultKeyRing>) -> Self {
        let (store, keyring) = (store.clone(), keyring.clone());
        let slots = Arc::new(CredentialSlots::new(store.clone(), keyring.clone()));
        let egress = Arc::new(EgressClientPool::default());
        let client = Arc::new(UpstreamOAuthClient::new(egress.clone()));
        let oauth = Arc::new(OAuthConnections::new(
            store.clone(),
            keyring.clone(),
            slots.clone(),
            client.clone(),
        ));
        Self {
            store,
            keyring,
            slots,
            client,
            oauth,
            egress,
        }
    }

    pub fn gateway(&self, hook: Arc<dyn JitApprovalHook>) -> McpGateway<SqliteStore> {
        McpGateway::new(
            self.store.clone(),
            self.keyring.clone(),
            self.slots.clone(),
            self.oauth.clone(),
            self.egress.clone(),
            hook,
        )
    }

    /// Stores a Credential the way the HTTP API does.
    pub async fn put(
        &self,
        service: &Service,
        kind: CredentialKind,
        payload: &impl serde::Serialize,
        expires_at: Option<i64>,
        now: i64,
    ) -> MastResult<Credential> {
        let guard = self.slots.lock(&service.id).await;
        self.slots
            .store(&guard, service, kind, payload, expires_at, now)
            .await
    }
}

pub async fn create_agent(store: &SqliteStore, user: &User, slug: &str) -> (Agent, SecretString) {
    let now = now_ms();
    let agent = Agent {
        id: AgentId::new(),
        owner_user_id: user.id.clone(),
        slug: slug.into(),
        display_name: slug.into(),
        description: String::new(),
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    store.create_agent(&agent).await.unwrap();
    let generated = generate_agent_token();
    store
        .create_agent_token(&AgentToken {
            id: AgentTokenId::new(),
            agent_id: agent.id.clone(),
            label: "mock".into(),
            token_prefix: generated.prefix,
            token_hash: generated.hash,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        })
        .await
        .unwrap();
    (agent, generated.plaintext)
}

pub async fn grant_for(
    store: &SqliteStore,
    user: &User,
    agent: &Agent,
    service: &Service,
) -> Grant {
    let now = now_ms();
    let grant = Grant {
        id: GrantId::new(),
        agent_id: agent.id.clone(),
        service_id: service.id.clone(),
        granted_by_user_id: user.id.clone(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 2,
        deny_cooldown_seconds: 0,
        revoked_at: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    store.create_grant(&grant).await.unwrap();
    let rules: Vec<_> = [
        ("read", PolicyEffect::Allow),
        ("review", PolicyEffect::Ask),
        ("write", PolicyEffect::Deny),
    ]
    .into_iter()
    .map(|(capability, effect)| PolicyRule {
        id: PolicyRuleId::new(),
        grant_id: grant.id.clone(),
        capability: capability.into(),
        effect,
        approval_mode: ApprovalMode::Any,
        constraints_json: "{}".into(),
        priority: 0,
        created_at: now,
        updated_at: now,
    })
    .collect();
    store.replace_policy_rules(&grant.id, &rules).await.unwrap();
    grant
}

pub struct TestHook {
    pub store: Arc<SqliteStore>,
    pub calls: Mutex<Vec<JitCallContext>>,
    pub approve: std::sync::atomic::AtomicBool,
}

impl TestHook {
    pub fn new(store: &Arc<SqliteStore>) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            calls: Mutex::default(),
            approve: false.into(),
        })
    }
}

/// Approves the exact call `ctx` once, the way an approver would.
pub async fn approve_once(store: &SqliteStore, ctx: &JitCallContext) -> JitResolution {
    let (agent, service) = (ctx.agent.id.as_str(), ctx.service.id.as_str());
    let call_hash = ctx.args.hash(agent, service, &ctx.capability).unwrap();
    let now = now_ms();
    let approval = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: ctx.grant.id.clone(),
        agent_id: ctx.agent.id.clone(),
        service_id: ctx.service.id.clone(),
        approver_user_id: ctx.vault.owner_user_id.clone(),
        capability: mast_policy::safe_capability(&ctx.capability),
        call_hash: call_hash.clone(),
        sanitized_args_json: "{}".into(),
        full_args_enc: None,
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Approved,
        decision_scope: Some(DecisionScope::Once),
        decided_by_user_id: Some(ctx.vault.owner_user_id.clone()),
        decided_at: Some(now),
        consumed_at: None,
        expires_at: now + 60_000,
        created_at: now,
        agent_token_id: ctx.agent_token.as_ref().map(|t| t.token_id.clone()),
        agent_token_prefix: ctx.agent_token.as_ref().map(|t| t.token_prefix.clone()),
        agent_token_label: ctx
            .agent_token
            .as_ref()
            .and_then(|t| sanitize_token_label(&t.token_label)),
    };
    let url = ctx.service.upstream_url.as_deref();
    store.create_approval_request(&approval, url).await.unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id.clone(),
        grant_id: ctx.grant.id.clone(),
        capability: ctx.capability.clone(),
        call_hash: Some(call_hash),
        remaining_uses: Some(1),
        expires_at: now + 60_000,
        revoked_at: None,
        created_at: now,
    };
    store.create_lease(&lease, url).await.unwrap();
    JitResolution::Approved {
        approval_id: approval.id,
        lease_id: Some(lease.id),
    }
}

#[async_trait::async_trait]
impl JitApprovalHook for TestHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        self.calls.lock().await.push(ctx.clone());
        Ok(if self.approve.load(Ordering::SeqCst) {
            approve_once(&self.store, &ctx).await
        } else {
            JitResolution::Pending(PendingApproval {
                approval_id: ApprovalRequestId::from_string("approval-from-hook"),
                review_path: "/approvals/approval-from-hook".into(),
                expires_at: 12345,
                retry_hint: "retry after approval".into(),
            })
        })
    }
}

pub struct Server(pub tokio::task::JoinHandle<()>);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serves `app` on a loopback port. Returns its base URL.
pub async fn serve(app: axum::Router) -> (String, Server) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = Server(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    (base, server)
}

pub async fn json_body(response: McpHttpResponse) -> Value {
    assert_eq!(response.status, StatusCode::OK);
    let bytes = match response.body {
        McpResponseBody::Bytes(bytes) => bytes.to_vec(),
        McpResponseBody::Stream(mut stream) => {
            let mut result = Vec::new();
            while let Some(chunk) = stream.next().await {
                result.extend_from_slice(&chunk.unwrap());
            }
            result
        }
    };
    serde_json::from_slice(&bytes).unwrap()
}
