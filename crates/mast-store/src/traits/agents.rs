//! Agents and their tokens.

use async_trait::async_trait;
use mast_core::*;

/// Changes to an Agent. `None` keeps what is stored.
#[derive(Clone, Debug, Default)]
pub struct AgentPatch {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub disabled: Option<bool>,
}

#[async_trait]
pub trait AgentRepo: Send + Sync {
    /// Only the row, without an Audit Event. Users create Agents through
    /// [`Self::create_agent_with_audit`].
    async fn create_agent(&self, agent: &Agent) -> MastResult<()>;
    /// Stores the Agent, which has to be the actor's own, and appends `agent.created`.
    async fn create_agent_with_audit(&self, agent: &Agent, actor: &UserId) -> MastResult<()>;
    async fn get_agent_by_id(&self, id: &AgentId) -> MastResult<Option<Agent>>;
    async fn get_agent_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Agent>>;
    async fn list_agents_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Agent>>;
    async fn list_all_agents(&self) -> MastResult<Vec<Agent>>;
    /// Updates the Agent, appends `agent.updated`, and (when disabled status changes) expires
    /// its pending Approval Requests and revokes its Leases, all in one `BEGIN IMMEDIATE`
    /// transaction. Nothing changes on error. `NotFound` if the actor has no such Agent.
    async fn update_agent(
        &self,
        id: &AgentId,
        actor: &UserId,
        patch: AgentPatch,
        now_ms: i64,
    ) -> MastResult<Agent>;
    /// Only the row, without an Audit Event. Users delete Agents through
    /// [`Self::delete_agent_with_audit`].
    async fn delete_agent(&self, id: &AgentId) -> MastResult<bool>;
    /// Deletes the Agent and appends `agent.deleted`. Returns `false`, and audits nothing, if the
    /// actor has no such Agent.
    async fn delete_agent_with_audit(
        &self,
        id: &AgentId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;

    /// Only the row, without an Audit Event. Users create tokens through
    /// [`Self::create_agent_token_with_audit`].
    async fn create_agent_token(&self, token: &AgentToken) -> MastResult<()>;
    /// Stores the token and appends `agent.token_created`. `NotFound` if the actor has no such
    /// Agent.
    async fn create_agent_token_with_audit(
        &self,
        token: &AgentToken,
        actor: &UserId,
    ) -> MastResult<()>;
    /// Exchanges the consumed `code` for `token`: stores the token and appends
    /// `oauth.inbound_token_issued` in one `BEGIN IMMEDIATE` transaction. Returns `false`, having
    /// stored neither, unless the token's Agent and the User who owns it are enabled then.
    async fn issue_agent_token_if_enabled(
        &self,
        token: &AgentToken,
        code: &InboundOAuthCode,
    ) -> MastResult<bool>;
    async fn get_agent_token_by_id(&self, id: &AgentTokenId) -> MastResult<Option<AgentToken>>;
    /// Returns the token row for `token_prefix` as stored (including revoked/expired);
    /// the caller must constant-time compare `token_hash` and check revocation/expiry.
    async fn get_agent_token_by_prefix(&self, token_prefix: &str)
    -> MastResult<Option<AgentToken>>;
    async fn list_tokens_for_agent(&self, agent_id: &AgentId) -> MastResult<Vec<AgentToken>>;
    async fn touch_agent_token_last_used(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<()>;
    /// Sets `revoked_at` if not already revoked. Returns `false` if missing or already revoked.
    /// Appends no Audit Event: Users revoke tokens through
    /// [`Self::revoke_agent_token_with_audit`].
    async fn revoke_agent_token(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<bool>;
    /// [`Self::revoke_agent_token`] for the token of an Agent of the actor's own, which also
    /// appends `agent.token_revoked` if it returns `true`.
    async fn revoke_agent_token_with_audit(
        &self,
        id: &AgentTokenId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
}
