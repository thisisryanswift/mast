use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::audit::append_event;
use super::authority::require_enabled;
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{AgentPatch, AgentRepo};

/// Expires the pending Approval Requests of an Agent, deletes their stored arguments, and revokes
/// its Leases, so that nothing it was in the middle of goes on.
pub(super) async fn end_pending_access(
    conn: &mut SqliteConnection,
    id: &AgentId,
    now_ms: i64,
) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "UPDATE approval_requests SET status = 'expired', full_args_enc = NULL \
             WHERE agent_id = ? AND status = 'pending'",
        )
        .bind(id.as_str())
        .execute(&mut *conn)
        .await,
    )?;
    exec_done(
        sqlx::query(
            "UPDATE approval_requests SET approval_proof_enc = NULL \
             WHERE agent_id = ? AND approval_proof_enc IS NOT NULL",
        )
        .bind(id.as_str())
        .execute(&mut *conn)
        .await,
    )?;
    exec_done(
        sqlx::query(
            "UPDATE ephemeral_leases SET revoked_at = ? WHERE revoked_at IS NULL \
             AND grant_id IN (SELECT id FROM grants WHERE agent_id = ?)",
        )
        .bind(now_ms)
        .bind(id.as_str())
        .execute(conn)
        .await,
    )
}

async fn insert_agent(conn: &mut SqliteConnection, a: &Agent) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "INSERT INTO agents (id, owner_user_id, slug, display_name, description, \
             disabled_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(a.id.as_str())
        .bind(a.owner_user_id.as_str())
        .bind(&a.slug)
        .bind(&a.display_name)
        .bind(&a.description)
        .bind(a.disabled_at)
        .bind(a.created_at)
        .bind(a.updated_at)
        .execute(conn)
        .await,
    )
}

async fn find_agent(conn: &mut SqliteConnection, id: &AgentId) -> MastResult<Option<Agent>> {
    map_opt(
        sqlx::query("SELECT * FROM agents WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::agent,
    )
}

/// The Agent `id`, if it is the actor's own. Nobody else may learn that it exists.
async fn own_agent(
    conn: &mut SqliteConnection,
    id: &AgentId,
    actor: &UserId,
) -> MastResult<Option<Agent>> {
    require_enabled(conn, actor).await?;
    let agent = find_agent(conn, id).await?;
    Ok(agent.filter(|agent| &agent.owner_user_id == actor))
}

async fn remove_agent(conn: &mut SqliteConnection, id: &AgentId) -> MastResult<bool> {
    affected(
        sqlx::query("DELETE FROM agents WHERE id = ?")
            .bind(id.as_str())
            .execute(conn)
            .await,
    )
    .map(|n| n > 0)
}

async fn insert_token(conn: &mut SqliteConnection, t: &AgentToken) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "INSERT INTO agent_tokens (id, agent_id, label, token_prefix, token_hash, \
             expires_at, revoked_at, last_used_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(t.id.as_str())
        .bind(t.agent_id.as_str())
        .bind(&t.label)
        .bind(&t.token_prefix)
        .bind(&t.token_hash)
        .bind(t.expires_at)
        .bind(t.revoked_at)
        .bind(t.last_used_at)
        .bind(t.created_at)
        .execute(conn)
        .await,
    )
}

async fn set_token_revoked(
    conn: &mut SqliteConnection,
    id: &AgentTokenId,
    now_ms: i64,
) -> MastResult<bool> {
    affected(
        sqlx::query("UPDATE agent_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now_ms)
            .bind(id.as_str())
            .execute(conn)
            .await,
    )
    .map(|n| n > 0)
}

#[async_trait]
impl AgentRepo for SqliteStore {
    async fn create_agent(&self, a: &Agent) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_agent(&mut conn, a).await
    }

    async fn create_agent_with_audit(&self, a: &Agent, actor: &UserId) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, actor).await?;
        if &a.owner_user_id != actor {
            return Err(MastError::Forbidden(
                "Users may only create Agents of their own".to_string(),
            ));
        }
        insert_agent(&mut tx, a).await?;
        let event = AuditRecord::AgentCreated { actor, agent: a }.at(a.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_agent_by_id(&self, id: &AgentId) -> MastResult<Option<Agent>> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        find_agent(&mut conn, id).await
    }

    async fn get_agent_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Agent>> {
        map_opt(
            sqlx::query("SELECT * FROM agents WHERE owner_user_id = ? AND slug = ?")
                .bind(owner_user_id.as_str())
                .bind(slug)
                .fetch_optional(self.pool())
                .await,
            rows::agent,
        )
    }

    async fn list_agents_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Agent>> {
        map_all(
            sqlx::query("SELECT * FROM agents WHERE owner_user_id = ? ORDER BY slug")
                .bind(owner_user_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::agent,
        )
    }

    async fn list_all_agents(&self) -> MastResult<Vec<Agent>> {
        map_all(
            sqlx::query("SELECT * FROM agents ORDER BY owner_user_id, slug")
                .fetch_all(self.pool())
                .await,
            rows::agent,
        )
    }

    async fn update_agent(
        &self,
        id: &AgentId,
        actor: &UserId,
        patch: AgentPatch,
        now_ms: i64,
    ) -> MastResult<Agent> {
        let mut tx = self.begin_immediate().await?;
        let Some(mut agent) = own_agent(&mut tx, id, actor).await? else {
            return Err(MastError::NotFound("agent not found".to_string()));
        };
        let was_disabled = agent.disabled_at.is_some();
        if let Some(display_name) = patch.display_name {
            agent.display_name = display_name;
        }
        if let Some(description) = patch.description {
            agent.description = description;
        }
        if let Some(disabled) = patch.disabled {
            agent.disabled_at = disabled.then(|| agent.disabled_at.unwrap_or(now_ms));
        }
        agent.updated_at = now_ms;
        exec_done(
            sqlx::query(
                "UPDATE agents SET display_name = ?, description = ?, disabled_at = ?, \
                 updated_at = ? WHERE id = ?",
            )
            .bind(&agent.display_name)
            .bind(&agent.description)
            .bind(agent.disabled_at)
            .bind(agent.updated_at)
            .bind(id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        let disabled_changed = agent.disabled_at.is_some() != was_disabled;
        // Re-enabling clears as well: a call that was authenticated before the Agent was disabled
        // may have added a request since.
        if disabled_changed {
            end_pending_access(&mut tx, id, now_ms).await?;
        }
        let event = AuditRecord::AgentUpdated {
            actor,
            agent: &agent,
            disabled_changed,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(agent)
    }

    async fn delete_agent(&self, id: &AgentId) -> MastResult<bool> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        remove_agent(&mut conn, id).await
    }

    async fn delete_agent_with_audit(
        &self,
        id: &AgentId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let Some(agent) = own_agent(&mut tx, id, actor).await? else {
            return Ok(false);
        };
        remove_agent(&mut tx, id).await?;
        let event = AuditRecord::AgentDeleted {
            actor,
            agent: &agent,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn create_agent_token(&self, t: &AgentToken) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_token(&mut conn, t).await
    }

    async fn create_agent_token_with_audit(
        &self,
        t: &AgentToken,
        actor: &UserId,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        if own_agent(&mut tx, &t.agent_id, actor).await?.is_none() {
            return Err(MastError::NotFound("agent not found".to_string()));
        }
        insert_token(&mut tx, t).await?;
        let event = AuditRecord::AgentTokenCreated { actor, token: t }.at(t.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn issue_agent_token_if_enabled(
        &self,
        token: &AgentToken,
        code: &InboundOAuthCode,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM agents JOIN users ON users.id = agents.owner_user_id \
             WHERE agents.id = ? AND agents.disabled_at IS NULL AND users.disabled_at IS NULL)",
        )
        .bind(token.agent_id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if !enabled {
            return Ok(false);
        }
        insert_token(&mut tx, token).await?;
        let event = AuditRecord::InboundTokenIssued { code, token }.at(token.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn get_agent_token_by_id(&self, id: &AgentTokenId) -> MastResult<Option<AgentToken>> {
        map_opt(
            sqlx::query("SELECT * FROM agent_tokens WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::agent_token,
        )
    }

    async fn get_agent_token_by_prefix(
        &self,
        token_prefix: &str,
    ) -> MastResult<Option<AgentToken>> {
        map_opt(
            sqlx::query("SELECT * FROM agent_tokens WHERE token_prefix = ?")
                .bind(token_prefix)
                .fetch_optional(self.pool())
                .await,
            rows::agent_token,
        )
    }

    async fn list_tokens_for_agent(&self, agent_id: &AgentId) -> MastResult<Vec<AgentToken>> {
        map_all(
            sqlx::query("SELECT * FROM agent_tokens WHERE agent_id = ? ORDER BY created_at, id")
                .bind(agent_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::agent_token,
        )
    }

    async fn touch_agent_token_last_used(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<()> {
        require_one(
            sqlx::query("UPDATE agent_tokens SET last_used_at = ? WHERE id = ?")
                .bind(now_ms)
                .bind(id.as_str())
                .execute(self.pool())
                .await,
            "agent token",
        )
    }

    async fn revoke_agent_token(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<bool> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        set_token_revoked(&mut conn, id, now_ms).await
    }

    async fn revoke_agent_token_with_audit(
        &self,
        id: &AgentTokenId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, actor).await?;
        let token = map_opt(
            sqlx::query(
                "SELECT t.* FROM agent_tokens t JOIN agents a ON a.id = t.agent_id \
                 WHERE t.id = ? AND a.owner_user_id = ?",
            )
            .bind(id.as_str())
            .bind(actor.as_str())
            .fetch_optional(&mut *tx)
            .await,
            rows::agent_token,
        )?;
        let Some(token) = token else {
            return Ok(false);
        };
        if !set_token_revoked(&mut tx, id, now_ms).await? {
            return Ok(false);
        }
        let event = AuditRecord::AgentTokenRevoked {
            actor,
            token: &token,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }
}
