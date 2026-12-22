use async_trait::async_trait;
use mast_core::*;
use sqlx::QueryBuilder;

use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{GrantListFilter, GrantRepo};

#[async_trait]
impl GrantRepo for SqliteStore {
    async fn create_grant(&self, g: &Grant) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO grants (id, agent_id, service_id, granted_by_user_id, \
                 unknown_tool_action, max_pending_approvals, deny_cooldown_seconds, expires_at, \
                 revoked_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(g.id.as_str())
            .bind(g.agent_id.as_str())
            .bind(g.service_id.as_str())
            .bind(g.granted_by_user_id.as_str())
            .bind(g.unknown_tool_action.as_str())
            .bind(g.max_pending_approvals)
            .bind(g.deny_cooldown_seconds)
            .bind(g.expires_at)
            .bind(g.revoked_at)
            .bind(g.created_at)
            .bind(g.updated_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn get_grant_by_id(&self, id: &GrantId) -> MastResult<Option<Grant>> {
        map_opt(
            sqlx::query("SELECT * FROM grants WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::grant,
        )
    }

    async fn get_grant_by_agent_and_service(
        &self,
        agent_id: &AgentId,
        service_id: &ServiceId,
    ) -> MastResult<Option<Grant>> {
        map_opt(
            sqlx::query("SELECT * FROM grants WHERE agent_id = ? AND service_id = ?")
                .bind(agent_id.as_str())
                .bind(service_id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::grant,
        )
    }

    async fn list_grants_for_user(
        &self,
        user_id: &UserId,
        filter: &GrantListFilter,
    ) -> MastResult<Vec<Grant>> {
        let mut qb = QueryBuilder::new(
            "SELECT g.* FROM grants g \
             JOIN services s ON s.id = g.service_id \
             JOIN agents a ON a.id = g.agent_id \
             WHERE (EXISTS ( \
                 SELECT 1 FROM vault_members vm \
                 WHERE vm.vault_id = s.vault_id AND vm.user_id = ",
        );
        qb.push_bind(user_id.as_str())
            .push(") OR a.owner_user_id = ")
            .push_bind(user_id.as_str())
            .push(")");
        if let Some(agent_id) = &filter.agent_id {
            qb.push(" AND g.agent_id = ").push_bind(agent_id.as_str());
        }
        if let Some(service_id) = &filter.service_id {
            qb.push(" AND g.service_id = ")
                .push_bind(service_id.as_str());
        }
        if let Some(vault_id) = &filter.vault_id {
            qb.push(" AND s.vault_id = ").push_bind(vault_id.as_str());
        }
        qb.push(" ORDER BY g.created_at, g.id");
        map_all(qb.build().fetch_all(self.pool()).await, rows::grant)
    }

    async fn update_grant(&self, g: &Grant) -> MastResult<()> {
        require_one(
            sqlx::query(
                "UPDATE grants SET unknown_tool_action = ?, max_pending_approvals = ?, \
                 deny_cooldown_seconds = ?, expires_at = ?, revoked_at = ?, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(g.unknown_tool_action.as_str())
            .bind(g.max_pending_approvals)
            .bind(g.deny_cooldown_seconds)
            .bind(g.expires_at)
            .bind(g.revoked_at)
            .bind(g.updated_at)
            .bind(g.id.as_str())
            .execute(self.pool())
            .await,
            "grant",
        )
    }

    async fn delete_grant(&self, id: &GrantId) -> MastResult<bool> {
        affected(
            sqlx::query("DELETE FROM grants WHERE id = ?")
                .bind(id.as_str())
                .execute(self.pool())
                .await,
        )
        .map(|n| n > 0)
    }

    async fn replace_policy_rules(
        &self,
        grant_id: &GrantId,
        rules: &[PolicyRule],
    ) -> MastResult<()> {
        if rules.iter().any(|r| &r.grant_id != grant_id) {
            return Err(MastError::Validation(
                "policy rule grant_id does not match target grant".to_string(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM grants WHERE id = ?")
            .bind(grant_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if exists.is_none() {
            return Err(MastError::NotFound("grant not found".to_string()));
        }
        sqlx::query("DELETE FROM policy_rules WHERE grant_id = ?")
            .bind(grant_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        for r in rules {
            sqlx::query(
                "INSERT INTO policy_rules (id, grant_id, capability, effect, constraints_json, \
                 priority, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(r.id.as_str())
            .bind(r.grant_id.as_str())
            .bind(&r.capability)
            .bind(r.effect.as_str())
            .bind(&r.constraints_json)
            .bind(r.priority)
            .bind(r.created_at)
            .bind(r.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        sqlx::query(
            "UPDATE ephemeral_leases SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL",
        )
        .bind(now_ms())
        .bind(grant_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn append_policy_rule(&self, r: &PolicyRule) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM grants WHERE id = ?")
            .bind(r.grant_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if exists.is_none() {
            return Err(MastError::NotFound("grant not found".to_string()));
        }
        sqlx::query(
            "INSERT INTO policy_rules (id, grant_id, capability, effect, constraints_json, \
             priority, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.id.as_str())
        .bind(r.grant_id.as_str())
        .bind(&r.capability)
        .bind(r.effect.as_str())
        .bind(&r.constraints_json)
        .bind(r.priority)
        .bind(r.created_at)
        .bind(r.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn list_policy_rules(&self, grant_id: &GrantId) -> MastResult<Vec<PolicyRule>> {
        map_all(
            sqlx::query(
                "SELECT * FROM policy_rules WHERE grant_id = ? ORDER BY priority, created_at, id",
            )
            .bind(grant_id.as_str())
            .fetch_all(self.pool())
            .await,
            rows::policy_rule,
        )
    }
}
