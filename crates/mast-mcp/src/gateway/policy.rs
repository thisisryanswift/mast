//! Policy Rules, Leases and JIT approvals for one MCP call.

use mast_core::*;
use mast_policy::{
    PolicyDecision, PolicyInput, evaluate_policy, is_reserved_tool_name, scrub_arguments,
};
use mast_store::Store;
use serde_json::{Value, json};

use super::access::CallAccess;
use super::audit::{AuditOutcome, ToolAudit};
use super::catalog::CatalogKind;
use super::rpc::{Rpc, capability_call};
use super::{McpGateway, McpHttpRequest, McpHttpResponse};
use crate::jit_hook::{JitCallContext, JitResolution};
use crate::oauth::UpstreamAuthHeader;

pub(super) enum Inspection {
    Forward,
    List(Vec<PolicyRule>),
    Catalog(CatalogKind),
    Tool {
        capability: String,
        audit: ToolAudit,
        auth: UpstreamAuthHeader,
    },
    Refusal(McpHttpResponse),
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) async fn inspect(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        match rpc.method {
            "tools/call" | "resources/read" | "prompts/get" => {
                self.inspect_tool(req, access, rpc).await
            }
            "tools/list" => Ok(Inspection::List(
                self.store.list_policy_rules(&access.grant.id).await?,
            )),
            method => {
                Ok(CatalogKind::from_method(method)
                    .map_or(Inspection::Forward, Inspection::Catalog))
            }
        }
    }

    pub(super) async fn inspect_tool(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        let (event, capability, args) = capability_call(rpc)?;
        let capability = capability.as_str();
        let call_args = CallArgs::new(args);
        let args = call_args.value();
        // Empty beyond the limits: then no Lease for one exact call can match, and approving is
        // refused, but the call is still subject to every other rule.
        let call_hash = call_args
            .hash(
                access.agent.id.as_str(),
                access.service.id.as_str(),
                capability,
            )
            .unwrap_or_default();
        let rules = self.store.list_policy_rules(&access.grant.id).await?;
        let mut audit = ToolAudit {
            event,
            args: scrub_arguments(args, access.service.audit_redaction_mode),
            matched_rule: None,
            approval: None,
            lease: None,
        };
        // A rule for the prompt `x` must never authorize a tool the upstream named `prompt:x`.
        if rpc.method == "tools/call" && is_reserved_tool_name(capability) {
            let reason = "Tool name uses a reserved namespace";
            return self
                .refuse_tool(
                    access,
                    req,
                    rpc,
                    AuditOutcome::tool(capability, &audit, AuditDecision::Deny, reason),
                    json!({"mast_error": "policy_denied", "reason": reason}),
                )
                .await;
        }
        // Explicit Deny rules MUST be checked before claiming or honoring any Lease (ADR 0003).
        let pre_lease = evaluate_policy(PolicyInput {
            grant: Some(&access.grant),
            rules: &rules,
            active_lease: None,
            capability,
            args,
            now_ms: req.now_ms,
        });
        // Locked calls and explicitly denied calls must never burn an otherwise usable Lease.
        let vault_locked = !self.keyring.is_unlocked(&access.vault.id);
        let explicitly_denied = matches!(
            pre_lease,
            PolicyDecision::Deny {
                matched_rule_id: Some(_),
                ..
            }
        );
        let mut lease = if vault_locked || explicitly_denied {
            None
        } else {
            self.store
                .try_consume_matching_lease(&access.grant.id, capability, &call_hash, req.now_ms)
                .await?
        };
        if let Some(lease) = &mut lease {
            self.record_lease_claim(lease, req.now_ms, &mut audit)
                .await?;
            // The Store returns the post-claim counter. The policy input represents
            // the use already claimed by this request, including the final use.
            if lease.remaining_uses == Some(0) {
                lease.remaining_uses = Some(1);
            }
        }
        let decision = evaluate_policy(PolicyInput {
            grant: Some(&access.grant),
            rules: &rules,
            active_lease: lease.as_ref(),
            capability,
            args,
            now_ms: req.now_ms,
        });
        let refusal = match decision {
            PolicyDecision::Deny {
                reason,
                matched_rule_id,
            } => {
                audit.matched_rule = matched_rule_id;
                Some((
                    AuditDecision::Deny,
                    "Policy denied",
                    json!({"mast_error": "policy_denied", "reason": reason}),
                ))
            }
            PolicyDecision::Ask {
                matched_rule_id, ..
            } => {
                audit.matched_rule = matched_rule_id;
                match self
                    .jit
                    .handle_ask(JitCallContext {
                        grant: access.grant.clone(),
                        agent: access.agent.clone(),
                        service: access.service.clone(),
                        vault: access.vault.clone(),
                        capability: capability.to_owned(),
                        args: call_args.clone(),
                        vault_locked,
                    })
                    .await?
                {
                    JitResolution::Approved {
                        approval_id,
                        lease_id,
                    } => {
                        let recheck_now = now_ms().max(req.now_ms);
                        // The hold can last a minute: the Agent token, Agent, Service,
                        // Grant, or its granter may have lost access meanwhile, and the
                        // approver only saw the endpoint this request was prepared for.
                        let mut refusal = "Grant is no longer active";
                        let fresh_grant = match self.authorize_at(req, recheck_now).await {
                            Ok(fresh)
                                if fresh.service.upstream_url != access.service.upstream_url
                                    // Holds the egress policy this call would be sent under.
                                    || fresh.service.config_json
                                        != access.service.config_json =>
                            {
                                refusal = "Service endpoint changed";
                                None
                            }
                            Ok(fresh) => {
                                Some(fresh.grant).filter(|grant| grant.id == access.grant.id)
                            }
                            Err(
                                MastError::Unauthorized(_)
                                | MastError::Forbidden(_)
                                | MastError::NotFound(_),
                            ) => None,
                            Err(error) => return Err(error),
                        };
                        let Some(fresh_grant) = fresh_grant else {
                            return self
                                .refuse_tool(
                                    access,
                                    req,
                                    rpc,
                                    AuditOutcome::tool(
                                        capability,
                                        &audit,
                                        AuditDecision::Deny,
                                        refusal,
                                    ),
                                    json!({"mast_error": "policy_denied", "reason": refusal}),
                                )
                                .await;
                        };
                        let fresh_rules = self.store.list_policy_rules(&fresh_grant.id).await?;
                        if let PolicyDecision::Deny {
                            reason,
                            matched_rule_id: Some(rule_id),
                        } = evaluate_policy(PolicyInput {
                            grant: Some(&fresh_grant),
                            rules: &fresh_rules,
                            active_lease: None,
                            capability,
                            args,
                            now_ms: recheck_now,
                        }) {
                            audit.matched_rule = Some(rule_id);
                            return self
                                .refuse_tool(
                                    access,
                                    req,
                                    rpc,
                                    AuditOutcome::tool(
                                        capability,
                                        &audit,
                                        AuditDecision::Deny,
                                        "Denied by updated Policy Rule",
                                    ),
                                    json!({"mast_error": "policy_denied", "reason": reason}),
                                )
                                .await;
                        }
                        audit.approval = Some(approval_id.clone());
                        if let Some(lease_id) = lease_id
                            && self.keyring.is_unlocked(&access.vault.id)
                        {
                            let claimed = self
                                .store
                                .try_consume_matching_lease(
                                    &access.grant.id,
                                    capability,
                                    &call_hash,
                                    now_ms().max(req.now_ms),
                                )
                                .await?;
                            let Some(claimed) = claimed.filter(|lease| {
                                lease.id == lease_id && lease.approval_request_id == approval_id
                            }) else {
                                return self.refuse_tool(access, req, rpc, AuditOutcome::tool(
                                    capability, &audit, AuditDecision::Deny, "Approval Lease unavailable",
                                ), json!({"mast_error": "policy_denied", "reason": "Approval Lease unavailable"})).await;
                            };
                            self.record_lease_claim(&claimed, req.now_ms, &mut audit)
                                .await?;
                        }
                        None
                    }
                    JitResolution::Pending {
                        approval_id,
                        review_path,
                        expires_at,
                        retry_hint,
                    } => {
                        audit.approval = Some(approval_id.clone());
                        Some((
                            AuditDecision::Ask,
                            "Approval pending",
                            json!({
                                "mast_error": "pending_approval", "approval_id": approval_id, "review_path": review_path,
                                "expires_at": expires_at, "retry_hint": retry_hint,
                            }),
                        ))
                    }
                    JitResolution::Denied {
                        reason,
                        cooldown_until,
                    } => Some((
                        AuditDecision::Deny,
                        "Approval denied",
                        json!({
                            "mast_error": "policy_denied", "reason": reason, "cooldown_until": cooldown_until,
                        }),
                    )),
                    JitResolution::RateLimited { reason } => Some((
                        AuditDecision::Deny,
                        "Approval rate limited",
                        json!({
                            "mast_error": "rate_limited", "reason": reason,
                        }),
                    )),
                }
            }
            PolicyDecision::Allow {
                matched_rule_id,
                lease_id,
                ..
            } => {
                audit.matched_rule = matched_rule_id;
                audit.lease = lease_id;
                None
            }
        };
        if let Some((decision, reason, payload)) = refusal {
            return self
                .refuse_tool(
                    access,
                    req,
                    rpc,
                    AuditOutcome::tool(capability, &audit, decision, reason),
                    payload,
                )
                .await;
        }

        match self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await
        {
            Ok(auth) => Ok(Inspection::Tool {
                capability: capability.to_owned(),
                audit,
                auth,
            }),
            Err(MastError::VaultLocked(_)) => {
                self.refuse_tool(
                    access,
                    req,
                    rpc,
                    AuditOutcome::tool(capability, &audit, AuditDecision::Deny, "Vault locked"),
                    json!({"mast_error": "vault_locked", "reason": "Vault is locked"}),
                )
                .await
            }
            Err(error) => {
                self.audit(
                    access,
                    req.now_ms,
                    AuditOutcome::tool(
                        capability,
                        &audit,
                        AuditDecision::Deny,
                        "Upstream Credential unavailable",
                    ),
                )
                .await?;
                Err(error)
            }
        }
    }

    pub(super) async fn record_lease_claim(
        &self,
        lease: &EphemeralLease,
        now: i64,
        audit: &mut ToolAudit,
    ) -> MastResult<()> {
        audit.lease = Some(lease.id.clone());
        audit.approval = Some(lease.approval_request_id.clone());
        if lease.remaining_uses == Some(0) {
            self.store
                .mark_approval_consumed(&lease.approval_request_id, now)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn refuse_tool(
        &self,
        access: &CallAccess,
        req: &McpHttpRequest,
        rpc: &Rpc<'_>,
        outcome: AuditOutcome<'_>,
        payload: Value,
    ) -> MastResult<Inspection> {
        self.audit(access, req.now_ms, outcome).await?;
        Ok(Inspection::Refusal(rpc.refuse(payload)))
    }
}
