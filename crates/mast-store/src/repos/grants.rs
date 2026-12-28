use std::collections::HashMap;

use async_trait::async_trait;
use mast_core::*;
use sqlx::{QueryBuilder, SqliteConnection};

use super::audit::append_event;
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::{corrupt, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{
    GrantListFilter, GrantRepo, GrantWrite, MAX_POLICY_BYTES, NewGrant, RuleConstraints, RuleDraft,
};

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
async fn replace_rules(
    conn: &mut SqliteConnection,
    grant_id: &GrantId,
    rules: &[PolicyRule],
) -> MastResult<()> {
    sqlx::query("DELETE FROM policy_rules WHERE grant_id = ?")
        .bind(grant_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(map_sqlx)?;
    for rule in rules {
        insert_policy_rule(conn, rule).await?;
    }
    Ok(())
}

async fn revoke_leases(
    conn: &mut SqliteConnection,
    grant_id: &GrantId,
    now_ms: i64,
) -> MastResult<()> {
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

/// Turns drafts into rules, resolving copied constraints against `current`. The size limit is
/// enforced before anything is copied, because many small drafts may copy one large original.
pub fn resolve_rules(
    grant_id: &GrantId,
    drafts: Vec<RuleDraft>,
    current: &[PolicyRule],
    max_bytes: usize,
    now_ms: i64,
) -> MastResult<Vec<PolicyRule>> {
    let originals: HashMap<_, _> = current
        .iter()
        .map(|rule| (&rule.id, rule.constraints_json.as_str()))
        .collect();
    let mut total: usize = 0;
    for draft in &drafts {
        let constraints = match &draft.constraints {
            RuleConstraints::Json(json) => json.as_str(),
            RuleConstraints::CopyOf(id) => originals.get(id).ok_or_else(|| {
                MastError::Conflict(
                    "constraints_from names a Policy Rule that is no longer on this Grant; \
                     reload and retry"
                        .to_string(),
                )
            })?,
        };
        total = total
            .checked_add(draft.capability.len())
            .and_then(|total| total.checked_add(constraints.len()))
            .filter(|total| *total <= max_bytes)
            .ok_or_else(|| {
                MastError::Validation(format!(
                    "Policy Rules may hold at most {max_bytes} bytes of capabilities and \
                     constraints in total"
                ))
            })?;
    }
    Ok(drafts
        .into_iter()
        .map(|draft| PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: grant_id.clone(),
            capability: draft.capability,
            effect: draft.effect,
            constraints_json: match draft.constraints {
                RuleConstraints::Json(json) => json,
                RuleConstraints::CopyOf(id) => originals[&id].to_owned(),
            },
            priority: draft.priority,
            created_at: now_ms,
            updated_at: now_ms,
        })
        .collect())
}

/// Checks ADR 0006 under the write lock: `owner`/`editor` of the Service's Vault manage any
/// Grant on it, a plain `member` only Grants they made for their own Agents. The caller's
/// earlier check may predate a demotion.
async fn require_manager(
    conn: &mut SqliteConnection,
    actor: &UserId,
    grant: &Grant,
) -> MastResult<AgentState> {
    let row: Option<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT vm.role, a.owner_user_id, a.disabled_at FROM services s \
         JOIN vault_members vm ON vm.vault_id = s.vault_id \
         JOIN users u ON u.id = vm.user_id AND u.disabled_at IS NULL \
         JOIN agents a ON a.id = ? \
         WHERE s.id = ? AND vm.user_id = ?",
    )
    .bind(grant.agent_id.as_str())
    .bind(grant.service_id.as_str())
    .bind(actor.as_str())
    .fetch_optional(conn)
    .await
    .map_err(map_sqlx)?;
    let Some((role, agent_owner, disabled_at)) = row else {
        return Err(MastError::NotFound("grant not found".to_string()));
    };
    let role = VaultMemberRole::parse(&role).ok_or_else(|| corrupt("vault_members.role", &role))?;
    let own = agent_owner == actor.as_str();
    if !role.can_grant_any_agent() && !(own && &grant.granted_by_user_id == actor) {
        return Err(MastError::Forbidden(
            "Vault members may only manage Grants they made for their own Agents".to_string(),
        ));
    }
    Ok(AgentState {
        enabled: disabled_at.is_none(),
        cross_user: !own,
    })
}

struct AgentState {
    enabled: bool,
    cross_user: bool,
}

async fn require_service_revision(
    conn: &mut SqliteConnection,
    id: &ServiceId,
    expected: Option<&str>,
) -> MastResult<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let service = map_opt(
        sqlx::query("SELECT * FROM services WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::service,
    )?;
    if service.is_none_or(|service| service_revision(&service) != expected) {
        return Err(MastError::Conflict(
            "This Service or its tools changed since they were reviewed; reload and retry"
                .to_string(),
        ));
    }
    Ok(())
}

fn grant_event(
    actor: &UserId,
    event_type: &str,
    reason: &str,
    vault_id: VaultId,
    grant: &Grant,
    details: serde_json::Value,
    now_ms: i64,
) -> NewAuditEvent {
    let mut meta = serde_json::json!({
        "grant_id": grant.id,
        "agent_id": grant.agent_id,
        "unknown_tool_action": grant.unknown_tool_action.as_str(),
        "max_pending_approvals": grant.max_pending_approvals,
        "deny_cooldown_seconds": grant.deny_cooldown_seconds,
        "revoked": grant.revoked_at.is_some(),
    });
    if let (Some(meta), serde_json::Value::Object(details)) = (meta.as_object_mut(), details) {
        meta.extend(details);
    }
    NewAuditEvent {
        id: AuditEventId::new(),
        occurred_at: now_ms,
        event_type: event_type.to_string(),
        actor_kind: ActorKind::User,
        actor_id: Some(actor.to_string()),
        owner_user_id: Some(actor.clone()),
        vault_id: Some(vault_id),
        service_id: Some(grant.service_id.clone()),
        credential_id: None,
        capability: None,
        decision: AuditDecision::Info,
        reason: reason.to_string(),
        sanitized_meta_json: meta.to_string(),
    }
}

fn audited_rules(rules: &[PolicyRule]) -> serde_json::Value {
    rules
        .iter()
        .map(|r| serde_json::json!({ "capability": r.capability, "effect": r.effect.as_str() }))
        .collect()
}

async fn vault_of(conn: &mut SqliteConnection, service_id: &ServiceId) -> MastResult<VaultId> {
    sqlx::query_scalar::<_, String>("SELECT vault_id FROM services WHERE id = ?")
        .bind(service_id.as_str())
        .fetch_one(conn)
        .await
        .map(VaultId::from)
        .map_err(map_sqlx)
}

#[async_trait]
impl GrantRepo for SqliteStore {
    async fn create_grant(&self, g: &Grant) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_grant(&mut conn, g).await
    }

    async fn create_grant_policy(&self, new: NewGrant) -> MastResult<()> {
        let NewGrant {
            grant,
            rules,
            expected_service_revision,
        } = new;
        let actor = grant.granted_by_user_id.clone();
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let agent = require_manager(&mut tx, &actor, &grant).await?;
        if !agent.enabled {
            return Err(MastError::NotFound("Agent not found".to_string()));
        }
        require_service_revision(
            &mut tx,
            &grant.service_id,
            expected_service_revision.as_deref(),
        )
        .await?;
        let rules = resolve_rules(&grant.id, rules, &[], MAX_POLICY_BYTES, grant.created_at)?;
        insert_grant(&mut tx, &grant).await?;
        for rule in &rules {
            insert_policy_rule(&mut tx, rule).await?;
        }
        let vault_id = vault_of(&mut tx, &grant.service_id).await?;
        let details = serde_json::json!({
            "cross_user": agent.cross_user,
            "rule_count": rules.len(),
            "rules": audited_rules(&rules),
        });
        let event = grant_event(
            &actor,
            "grant.created",
            "grant created",
            vault_id,
            &grant,
            details,
            grant.created_at,
        );
        append_event(&mut tx, event).await?;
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
                 WHERE vm.vault_id = s.vault_id AND vm.role IN ('owner', 'editor') \
                   AND vm.user_id = ",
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
        replace_rules(&mut tx, grant_id, rules).await?;
        revoke_leases(&mut tx, grant_id, now_ms()).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn write_grant_policy(&self, write: GrantWrite) -> MastResult<Grant> {
        let GrantWrite {
            actor,
            grant_id,
            unknown_tool_action,
            max_pending_approvals,
            deny_cooldown_seconds,
            rules,
            revoked,
            expected,
            event_type,
            now_ms,
        } = write;
        let copies = rules
            .iter()
            .flatten()
            .any(|draft| matches!(draft.constraints, RuleConstraints::CopyOf(_)));
        if copies && expected.grant_revision.is_none() && expected.rule_ids.is_none() {
            return Err(MastError::Validation(
                "constraints_from requires expected_grant_revision or expected_rule_ids"
                    .to_string(),
            ));
        }
        if revoked == Some(false) && expected.grant_revision.is_none() {
            return Err(MastError::Validation(
                "restoring a Grant requires expected_grant_revision".to_string(),
            ));
        }
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let current = find_grant(&mut tx, &grant_id).await?;
        require_manager(&mut tx, &actor, &current).await?;
        let current_rules = rules_of(&mut tx, &grant_id).await?;
        let stale = |what: &str| {
            MastError::Conflict(format!("{what} since it was loaded; reload and retry"))
        };
        if let Some(mut ids) = expected.rule_ids {
            let mut current_ids: Vec<_> = current_rules.iter().map(|r| r.id.clone()).collect();
            current_ids.sort_unstable();
            ids.sort_unstable();
            if ids != current_ids {
                return Err(stale("The rules on this Grant changed"));
            }
        }
        if expected
            .grant_revision
            .is_some_and(|revision| revision != grant_revision(&current, &current_rules))
        {
            return Err(stale("This Grant changed"));
        }
        // The caller read the clock before waiting for this lock.
        let checked_at = mast_core::now_ms().max(now_ms);
        if expected.active && current.status(checked_at) != GrantStatus::Active {
            return Err(MastError::Conflict(format!(
                "This Grant is {}",
                current.status(checked_at).as_str()
            )));
        }
        require_service_revision(
            &mut tx,
            &current.service_id,
            expected.service_revision.as_deref(),
        )
        .await?;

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
        match revoked {
            Some(true) => grant.revoked_at = current.revoked_at.or(Some(now_ms)),
            Some(false) => grant.revoked_at = None,
            None => {}
        }
        let same_grant = grant.unknown_tool_action == current.unknown_tool_action
            && grant.max_pending_approvals == current.max_pending_approvals
            && grant.deny_cooldown_seconds == current.deny_cooldown_seconds
            && grant.revoked_at == current.revoked_at;
        let new_rules = rules
            .map(|drafts| {
                resolve_rules(&grant_id, drafts, &current_rules, MAX_POLICY_BYTES, now_ms)
            })
            .transpose()?
            .filter(|rules| rule_contents(rules) != rule_contents(&current_rules));
        if same_grant && new_rules.is_none() {
            return Ok(current);
        }
        grant.updated_at = now_ms;
        write_grant(&mut tx, &grant).await?;
        if let Some(rules) = &new_rules {
            replace_rules(&mut tx, &grant_id, rules).await?;
        }
        revoke_leases(&mut tx, &grant_id, now_ms).await?;
        let vault_id = vault_of(&mut tx, &grant.service_id).await?;
        let details = match &new_rules {
            Some(rules) => serde_json::json!({ "rules": audited_rules(rules) }),
            None => serde_json::json!({}),
        };
        let reason = match (current.revoked_at, grant.revoked_at) {
            (None, Some(_)) => "grant revoked",
            (Some(_), None) => "grant restored",
            _ if new_rules.is_some() => "policy rules replaced",
            _ => "grant updated",
        };
        let event = grant_event(
            &actor, event_type, reason, vault_id, &grant, details, now_ms,
        );
        append_event(&mut tx, event).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copied_constraints_count_towards_the_size_limit_every_time() {
        let grant_id = GrantId::new();
        let original = PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: grant_id.clone(),
            capability: "x".into(),
            effect: PolicyEffect::Deny,
            constraints_json: "c".repeat(30),
            priority: 0,
            created_at: 0,
            updated_at: 0,
        };
        let copy = |id: &PolicyRuleId| RuleDraft {
            capability: "ab".into(),
            effect: PolicyEffect::Deny,
            constraints: RuleConstraints::CopyOf(id.clone()),
            priority: 0,
        };
        let resolve = |count, id: &PolicyRuleId| {
            let current = std::slice::from_ref(&original);
            resolve_rules(&grant_id, vec![copy(id); count], current, 100, 0)
        };
        let rules = resolve(3, &original.id).unwrap();
        assert!(
            rules
                .iter()
                .all(|r| r.constraints_json == original.constraints_json)
        );
        assert!(matches!(
            resolve(4, &original.id),
            Err(MastError::Validation(_))
        ));
        assert!(matches!(
            resolve(1, &PolicyRuleId::new()),
            Err(MastError::Conflict(_))
        ));
    }
}
