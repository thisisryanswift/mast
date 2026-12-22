#![allow(dead_code)]

use std::sync::atomic::Ordering;

use futures::StreamExt;
use http::StatusCode;
use mast_core::*;
use mast_crypto::generate_agent_token;
use mast_mcp::*;
use mast_store::*;
use serde_json::Value;
use tokio::sync::Mutex;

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
        constraints_json: "{}".into(),
        priority: 0,
        created_at: now,
        updated_at: now,
    })
    .collect();
    store.replace_policy_rules(&grant.id, &rules).await.unwrap();
    grant
}

#[derive(Default)]
pub struct TestHook {
    pub calls: Mutex<Vec<JitCallContext>>,
    pub approve: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl JitApprovalHook for TestHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        self.calls.lock().await.push(ctx);
        let approval_id = ApprovalRequestId::from_string("approval-from-hook");
        Ok(if self.approve.load(Ordering::SeqCst) {
            JitResolution::Approved {
                approval_id,
                lease_id: None,
            }
        } else {
            JitResolution::Pending {
                approval_id,
                review_path: "/approvals/approval-from-hook".into(),
                expires_at: 12345,
                retry_hint: "retry after approval".into(),
            }
        })
    }
}

pub struct Server(pub tokio::task::JoinHandle<()>);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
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
