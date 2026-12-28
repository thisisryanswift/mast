use async_trait::async_trait;
use mast_core::*;
use sqlx::{QueryBuilder, SqliteConnection};

use super::audit::append_event;
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{GrantListFilter, GrantPolicyUpdate, GrantRepo};

pub(super) async fn insert_policy_rule(
    conn: &mut SqliteConnection,
    r: &PolicyRule,
) -> MastResult<()> {
    exec_done(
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
        .execute(conn)
        .await,
    )
}

async fn insert_grant(conn: &mut SqliteConnection, g: &Grant) -> MastResult<()> {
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
        .execute(conn)
        .await,
    )
}

async fn write_grant(conn: &mut SqliteConnection, g: &Grant) -> MastResult<()> {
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
        .execute(conn)
        .await,
        "grant",
    )
}

async fn find_grant(conn: &mut SqliteConnection, id: &GrantId) -> MastResult<Grant> {
    map_opt(
        sqlx::query("SELECT * FROM grants WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::grant,
    )?
    .ok_or_else(|| MastError::NotFound("grant not found".to_string()))
}

async fn rules_of(conn: &mut SqliteConnection, grant_id: &GrantId) -> MastResult<Vec<PolicyRule>> {
    map_all(
        sqlx::query(
            "SELECT * FROM policy_rules WHERE grant_id = ? ORDER BY priority, created_at, id",
        )
        .bind(grant_id.as_str())
        .fetch_all(conn)
        .await,
        rows::policy_rule,
    )
}

fn require_rules_of(grant_id: &GrantId, rules: &[PolicyRule]) -> MastResult<()> {
    if rules.iter().any(|r| &r.grant_id != grant_id) {
        return Err(MastError::Validation(
            "policy rule grant_id does not match target grant".to_string(),
        ));
    }
    Ok(())
}

/// What a rule set means, ignoring order, IDs and timestamps.
fn rule_contents(rules: &[PolicyRule]) -> Vec<(&str, &str, i64, String)> {
    let mut contents: Vec<_> = rules
        .iter()
        .map(|r| {
            let constraints = serde_json::from_str::<serde_json::Value>(&r.constraints_json)
                .map_or_else(|_| r.constraints_json.clone(), |value| value.to_string());
            (
                r.capability.as_str(),
                r.effect.as_str(),
                r.priority,
                constraints,
            )
        })
        .collect();
    contents.sort_unstable();
    contents
}

/// `conn` must be inside a transaction.
async fn replace_rules_and_revoke_leases(
    conn: &mut SqliteConnection,
    grant_id: &GrantId,
    rules: &[PolicyRule],
    now_ms: i64,
) -> MastResult<()> {
    sqlx::query("DELETE FROM policy_rules WHERE grant_id = ?")
        .bind(grant_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(map_sqlx)?;
    for rule in rules {
        insert_policy_rule(conn, rule).await?;
    }
    sqlx::query(
        "UPDATE ephemeral_leases SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL",
    )
    .bind(now_ms)
    .bind(grant_id.as_str())
    .execute(conn)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

#[async_trait]
impl GrantRepo for SqliteStore {
    async fn create_grant(&self, g: &Grant) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_grant(&mut conn, g).await
    }

    async fn create_grant_with_rules(
        &self,
        grant: &Grant,
        rules: &[PolicyRule],
        audit_event: NewAuditEvent,
    ) -> MastResult<()> {
        require_rules_of(&grant.id, rules)?;
        let mut tx = self.begin_immediate().await?;
        insert_grant(&mut tx, grant).await?;
        for rule in rules {
            insert_policy_rule(&mut tx, rule).await?;
        }
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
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
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        write_grant(&mut conn, g).await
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
        require_rules_of(grant_id, rules)?;
        let mut tx = self.begin_immediate().await?;
        find_grant(&mut tx, grant_id).await?;
        replace_rules_and_revoke_leases(&mut tx, grant_id, rules, now_ms()).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn save_grant_policy(&self, update: GrantPolicyUpdate) -> MastResult<Grant> {
        let GrantPolicyUpdate {
            grant_id,
            unknown_tool_action,
            max_pending_approvals,
            deny_cooldown_seconds,
            rules,
            expected_rule_ids,
            audit_event,
            now_ms,
        } = update;
        require_rules_of(&grant_id, &rules)?;
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let current = find_grant(&mut tx, &grant_id).await?;
        let current_rules = rules_of(&mut tx, &grant_id).await?;
        if let Some(mut expected) = expected_rule_ids {
            let mut ids: Vec<_> = current_rules.iter().map(|r| r.id.clone()).collect();
            ids.sort_unstable();
            expected.sort_unstable();
            if ids != expected {
                return Err(MastError::Conflict(
                    "Policy Rules on this Grant changed since they were loaded; reload and retry"
                        .to_string(),
                ));
            }
        }
        let mut grant = current.clone();
        if let Some(action) = unknown_tool_action {
            grant.unknown_tool_action = action;
        }
        if let Some(max) = max_pending_approvals {
            grant.max_pending_approvals = max;
        }
        if let Some(cooldown) = deny_cooldown_seconds {
            grant.deny_cooldown_seconds = cooldown;
        }
        let same_settings = grant.unknown_tool_action == current.unknown_tool_action
            && grant.max_pending_approvals == current.max_pending_approvals
            && grant.deny_cooldown_seconds == current.deny_cooldown_seconds;
        if same_settings && rule_contents(&current_rules) == rule_contents(&rules) {
            return Ok(current);
        }
        grant.updated_at = now_ms;
        write_grant(&mut tx, &grant).await?;
        replace_rules_and_revoke_leases(&mut tx, &grant_id, &rules, now_ms).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(grant)
    }

    async fn append_policy_rule(&self, r: &PolicyRule) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        find_grant(&mut tx, &r.grant_id).await?;
        insert_policy_rule(&mut tx, r).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn list_policy_rules(&self, grant_id: &GrantId) -> MastResult<Vec<PolicyRule>> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        rules_of(&mut conn, grant_id).await
    }
}
