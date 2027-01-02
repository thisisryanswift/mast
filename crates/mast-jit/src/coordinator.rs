//! Hybrid wait-then-ticket JIT Approval coordinator (ADR 0004, architecture §6).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mast_access::vault::{UnlockError, VaultUnlocker};
use mast_core::{
    Agent, AgentTokenAttribution, ApprovalActionToken, ApprovalActionTokenId, ApprovalMode,
    ApprovalRequest, ApprovalRequestId, ApprovalStatus, AuditRecord, CallArgs, CallTarget,
    DecisionScope, DecisionVia, EphemeralLease, Grant, LeaseId, MastError, MastResult,
    NotificationFailure, PolicyEffect, PolicyRule, PolicyRuleId, QuickDecisionAction, Scrubbed,
    SecretBytes, SecretString, Service, UserId, Vault, VaultId, VaultLockPolicy,
    canonical_json_string, sanitize_token_label, sanitize_token_prefix,
};
use mast_crypto::Key256;
use mast_store::{ApprovalDecision, ApprovalOutcome, PasskeyUse, ReviewedCall, Store};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::full_args::{open_call, seal_call};
use crate::notify::{
    ApprovalAlert, NotificationDispatcher, QuickActionTokens, decrypt_channel_config,
};

/// Default inline hold window before falling back to a `pending_approval` ticket.
pub const DEFAULT_HOLD_WINDOW: Duration = Duration::from_secs(60);
/// Default lifetime of a pending Approval Request.
pub const DEFAULT_REQUEST_TTL: Duration = Duration::from_secs(600);
/// Window an `approve_once` Lease stays claimable for an idempotent retry.
pub const ONCE_LEASE_WINDOW_MS: i64 = 300_000;
/// Lifetime (`60s`) of a single-use WebAuthn Passkey approval proof (`X-MAST-Approval-Proof`)
/// and its paired single-use Lease (`docs/api-contract.md` §16).
pub const PASSKEY_PROOF_WINDOW_MS: i64 = 60_000;
/// Maximum `approve_lease` TTL (24h).
pub const MAX_LEASE_TTL_SECONDS: i64 = 86_400;

/// Alerts leave MAST, so they only ever carry this much of the scrubbed arguments.
const ARGS_PREVIEW_MAX_CHARS: usize = 200;
const MAX_SLUG_CHARS: usize = 64;
const BROADCAST_CAPACITY: usize = 256;

#[derive(Clone, Debug)]
pub struct JitConfig {
    pub hold_window: Duration,
    pub default_request_ttl: Duration,
    /// Origin of the MAST PWA, used for deep links `{public_base_url}/approve/{id}`.
    pub public_base_url: String,
    /// Host key encrypting `notification_channels.config_enc` and
    /// `approval_requests.full_args_enc`.
    pub channel_enc_key: Key256,
}

impl JitConfig {
    /// Config with the default 60s hold window and 10 minute request TTL.
    pub fn new(public_base_url: impl Into<String>, channel_enc_key: Key256) -> Self {
        Self {
            hold_window: DEFAULT_HOLD_WINDOW,
            default_request_ttl: DEFAULT_REQUEST_TTL,
            public_base_url: public_base_url.into(),
            channel_enc_key,
        }
    }

    pub fn review_url(&self, approval_id: &ApprovalRequestId) -> String {
        format!(
            "{}{}",
            self.public_base_url.trim_end_matches('/'),
            review_path(approval_id)
        )
    }

    /// Endpoint redeeming a single-use quick-action token.
    fn quick_decide_url(&self) -> String {
        format!(
            "{}/api/v1/approvals/quick-decide",
            self.public_base_url.trim_end_matches('/')
        )
    }
}

/// PWA path for an Approval Request card.
pub fn review_path(approval_id: &ApprovalRequestId) -> String {
    format!("/approve/{approval_id}")
}

/// A call that hit an `ask` decision. The caller has already resolved and
/// authenticated these rows; the coordinator re-checks their consistency.
#[derive(Clone)]
pub struct JitRequestInput {
    pub grant: Grant,
    pub agent: Agent,
    pub agent_token: Option<AgentTokenAttribution>,
    pub service: Service,
    pub vault: Vault,
    pub capability: String,
    /// The exact arguments, not scrubbed. `call_hash` is computed from them, and only
    /// approvers see them.
    pub args: CallArgs,
    /// Scrubbed and shown in place of `args` in history and alerts, if even scrubbed `args`
    /// would say too much there.
    pub summary_args: Option<Value>,
    /// Whether to wait for an inline decision. If not, the ticket is returned at once.
    pub may_hold: bool,
}

impl fmt::Debug for JitRequestInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JitRequestInput")
            .field("grant", &self.grant.id)
            .field("agent", &self.agent.id)
            .field(
                "agent_token_id",
                &self.agent_token.as_ref().map(|t| &t.token_id),
            )
            .field("service", &self.service.id)
            .field("vault", &self.vault.id)
            .field(
                "capability",
                &mast_policy::safe_capability(&self.capability),
            )
            .field("args", &self.args)
            .finish_non_exhaustive()
    }
}

/// The ticket an Agent gets for a call nobody has decided about yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    pub approval_id: ApprovalRequestId,
    pub review_path: String,
    pub expires_at: i64,
    pub retry_hint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JitOutcome {
    /// Approved, with a Lease that is still to be claimed. There may be none left if the
    /// approval also added an `allow` Policy Rule.
    ApprovedInline {
        approval_id: ApprovalRequestId,
        lease_id: Option<LeaseId>,
    },
    PendingTicket(PendingApproval),
    Denied {
        reason: String,
        cooldown_until: Option<i64>,
        /// The request that this was decided by, unless there never was one.
        approval_id: Option<ApprovalRequestId>,
    },
    RateLimited {
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionAction {
    ApproveOnce,
    ApproveLease { ttl_seconds: i64 },
    PromoteAllow,
    Deny,
}

/// Cryptographically verified per-request WebAuthn Passkey proof (`once_passkey`).
#[derive(Clone, Debug)]
pub struct VerifiedPasskeyApproval {
    /// Sealed `X-MAST-Approval-Proof` envelope bound to `(approval_id, call_hash)`.
    pub approval_proof_enc: SecretBytes,
    /// Proof & single-use Lease expiry timestamp signed inside the WebAuthn challenge.
    pub expires_at: i64,
    /// Verified Passkey counter/state update to commit in the same `BEGIN IMMEDIATE` transaction.
    pub passkey_use: PasskeyUse,
}

#[derive(Clone, Debug)]
pub struct DecideInput {
    pub approval_id: ApprovalRequestId,
    /// The authenticated User deciding: the request's approver or any `owner` /
    /// `editor` member of the Service's Vault.
    pub approver_user_id: UserId,
    pub decision: DecisionAction,
    pub via: DecisionVia,
    /// Enables one-step Unlock + Approve when the target Vault is RAM-Locked and locked.
    /// For a member with a `user_pq_wrapped` Vault Key wrapper this is their own
    /// account password; otherwise it is the Vault master password.
    pub vault_master_password: Option<SecretString>,
    /// Verified per-request WebAuthn Passkey proof for `once_passkey` approvals.
    pub passkey_approval: Option<VerifiedPasskeyApproval>,
}

#[derive(Clone, Debug)]
pub struct DecideOutput {
    pub approval: ApprovalRequest,
    pub lease_id: Option<LeaseId>,
    pub vault_unlocked: bool,
}

/// Published on every decision; wakes inline waiters and feeds PWA live updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalBroadcastEvent {
    pub approval_id: ApprovalRequestId,
    pub approver_user_id: UserId,
    pub status: ApprovalStatus,
    pub decision_scope: Option<DecisionScope>,
    pub lease_id: Option<LeaseId>,
    pub decided_at: i64,
}

/// What happened to an Approval Request, for live approval streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStreamAction {
    Created,
    Decided,
}

impl ApprovalStreamAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Decided => "decided",
        }
    }
}

/// Published when an Approval Request is created or decided. `approver_user_ids`
/// lists every User allowed to decide it, so a stream can route the event to
/// each of their sessions (e.g. `GET /api/v1/approvals/stream`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalStreamEvent {
    pub approval_id: ApprovalRequestId,
    pub vault_id: VaultId,
    pub approver_user_ids: Vec<UserId>,
    pub action: ApprovalStreamAction,
}

/// Active inline holds: `hold_until_ms` plus the number of waiters holding it.
type HoldMap = RwLock<HashMap<ApprovalRequestId, (usize, i64)>>;

/// Removes its waiter from the hold map on drop, including on error or cancellation.
struct HoldGuard<'a> {
    holds: &'a HoldMap,
    id: ApprovalRequestId,
}

impl<'a> HoldGuard<'a> {
    fn register(holds: &'a HoldMap, id: &ApprovalRequestId, hold_until_ms: i64) -> Self {
        let mut map = holds.write().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(id.clone()).or_insert((0, hold_until_ms));
        entry.0 += 1;
        entry.1 = entry.1.max(hold_until_ms);
        Self {
            holds,
            id: id.clone(),
        }
    }
}

impl Drop for HoldGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.holds.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&self.id) {
            entry.0 -= 1;
            if entry.0 == 0 {
                map.remove(&self.id);
            }
        }
    }
}

pub struct JitCoordinator<S: Store> {
    store: Arc<S>,
    unlocker: Arc<VaultUnlocker<S>>,
    dispatcher: Arc<dyn NotificationDispatcher>,
    config: JitConfig,
    events_tx: broadcast::Sender<ApprovalBroadcastEvent>,
    stream_tx: broadcast::Sender<ApprovalStreamEvent>,
    active_holds: HoldMap,
    /// Makes "find a matching ticket, check the pending cap, create one" atomic.
    ticket_lock: tokio::sync::Mutex<()>,
}

impl<S: Store + 'static> JitCoordinator<S> {
    pub fn new(
        store: Arc<S>,
        unlocker: Arc<VaultUnlocker<S>>,
        dispatcher: Arc<dyn NotificationDispatcher>,
        config: JitConfig,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (stream_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            store,
            unlocker,
            dispatcher,
            config,
            events_tx,
            stream_tx,
            active_holds: RwLock::default(),
            ticket_lock: tokio::sync::Mutex::default(),
        }
    }

    pub fn config(&self) -> &JitConfig {
        &self.config
    }

    /// Live decision stream (e.g. for PWA server-sent events).
    pub fn subscribe(&self) -> broadcast::Receiver<ApprovalBroadcastEvent> {
        self.events_tx.subscribe()
    }

    /// Created + decided events for every Approval Request (approval list SSE).
    pub fn subscribe_stream(&self) -> broadcast::Receiver<ApprovalStreamEvent> {
        self.stream_tx.subscribe()
    }

    /// When an Agent call is currently held open inline for this request, the
    /// epoch-ms instant its hold window ends. `None` once it resolves or times out.
    pub fn hold_until_ms(&self, id: &ApprovalRequestId) -> Option<i64> {
        self.active_holds
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .map(|(_, until)| *until)
    }

    /// Every User allowed to decide requests for `vault`: its `owner` and `editor`
    /// members, falling back to the Vault owner.
    async fn approvers(&self, vault: &Vault) -> MastResult<Vec<UserId>> {
        let mut approvers = self.store.list_vault_approvers(&vault.id).await?;
        if approvers.is_empty() {
            approvers.push(vault.owner_user_id.clone());
        }
        Ok(approvers)
    }

    /// Runs the hybrid wait-then-ticket protocol for an `ask` call.
    pub async fn request_approval(
        &self,
        input: JitRequestInput,
        now_ms: i64,
    ) -> MastResult<JitOutcome> {
        validate_request(&input, now_ms)?;
        let JitRequestInput {
            grant,
            agent,
            agent_token,
            service,
            vault,
            capability,
            args,
            summary_args,
            may_hold,
        } = input;
        let shown_capability = Scrubbed::capability(&capability);
        let target = CallTarget {
            agent: &agent,
            token: agent_token.as_ref(),
            vault: &vault,
            service: &service,
        };

        // An approver has to be able to see all of what they approve.
        let hashed = args.hash(agent.id.as_str(), service.id.as_str(), &capability);
        let (canonical_args, call_hash) = match (args.canonical_json(), hashed) {
            (Ok(canonical), Ok(hash)) => (canonical, hash),
            (Err(limit), _) | (_, Err(limit)) => {
                self.store
                    .append_audit_event(
                        AuditRecord::ApprovalArgsTooLarge {
                            target,
                            capability: &shown_capability,
                            grant: &grant.id,
                            limit,
                        }
                        .at(now_ms),
                    )
                    .await?;
                return Ok(JitOutcome::Denied {
                    reason: format!("the arguments are too large for approval: {limit}"),
                    cooldown_until: None,
                    approval_id: None,
                });
            }
        };

        let call_hash_hex = hex::encode(&call_hash);

        // 1. Denial cooldown: an identical call denied recently is refused silently.
        let cooldown_ms = grant.deny_cooldown_seconds.max(0).saturating_mul(1000);
        if cooldown_ms > 0
            && let Some(denied) = self
                .store
                .find_recent_denied_approval(&grant.id, &call_hash, now_ms - cooldown_ms)
                .await?
        {
            let denied = denied.request;
            let cooldown_until = denied.decided_at.unwrap_or(now_ms) + cooldown_ms;
            self.store
                .append_audit_event(
                    AuditRecord::ApprovalCooldownBlocked {
                        target,
                        capability: &shown_capability,
                        denied: &denied,
                        cooldown_until,
                    }
                    .at(now_ms),
                )
                .await?;
            return Ok(JitOutcome::Denied {
                reason: "an identical call was denied recently; cooldown in effect".into(),
                cooldown_until: Some(cooldown_until),
                approval_id: Some(denied.id),
            });
        }

        // 3. Subscribe before persisting/notifying so no decision can be missed.
        let mut events = self.events_tx.subscribe();

        let ticket_guard = self.ticket_lock.lock().await;
        // Idempotent retry while still pending: reuse the ticket, no new alert.
        let existing = self
            .store
            .find_pending_approval(&grant.id, &call_hash, now_ms)
            .await?
            .map(|summary| summary.request);

        let hold_window_ms = i64::try_from(self.config.hold_window.as_millis()).unwrap_or(i64::MAX);
        // Never beyond the request itself, by the real clock: the caller's may be behind.
        let hold_until = |approval: &ApprovalRequest| {
            let now = mast_core::now_ms().max(now_ms);
            now.saturating_add(hold_window_ms).min(approval.expires_at)
        };
        let register = |approval: &ApprovalRequest| {
            may_hold.then(|| {
                HoldGuard::register(&self.active_holds, &approval.id, hold_until(approval))
            })
        };
        let (approval, _hold) = match existing {
            Some(approval) => {
                drop(ticket_guard);
                let hold = register(&approval);
                (approval, hold)
            }
            None => {
                // 2. Per-grant pending cap.
                let pending = self
                    .store
                    .count_pending_approvals_for_grant(&grant.id, now_ms)
                    .await?;
                if pending >= grant.max_pending_approvals {
                    self.store
                        .append_audit_event(
                            AuditRecord::ApprovalRateLimited {
                                target,
                                capability: &shown_capability,
                                grant: &grant,
                                pending,
                            }
                            .at(now_ms),
                        )
                        .await?;
                    return Ok(JitOutcome::RateLimited {
                        reason: format!(
                            "{pending} approval requests already pending for this grant (max {})",
                            grant.max_pending_approvals
                        ),
                    });
                }

                // 4. Persist the durable ticket: scrubbed arguments, exact ones sealed, and
                // snapshotted matching rule `approval_mode`.
                let current_rules = self.store.list_policy_rules(&grant.id).await?;
                let approval_mode = mast_policy::effective_ask_mode(
                    &grant,
                    &current_rules,
                    &capability,
                    args.value(),
                    now_ms,
                );
                let sanitized = mast_policy::scrub_arguments(
                    summary_args.as_ref().unwrap_or(args.value()),
                    service.audit_redaction_mode,
                );
                let approval_id = ApprovalRequestId::new();
                let full_args_enc = seal_call(
                    &self.config.channel_enc_key,
                    &approval_id,
                    &call_hash,
                    &capability,
                    canonical_args,
                )?;
                let ttl_ms =
                    i64::try_from(self.config.default_request_ttl.as_millis()).unwrap_or(i64::MAX);
                let (agent_token_id, agent_token_prefix, agent_token_label) = match &agent_token {
                    Some(tok) => (
                        Some(tok.token_id.clone()),
                        sanitize_token_prefix(&tok.token_prefix),
                        sanitize_token_label(&tok.token_label),
                    ),
                    None => (None, None, None),
                };
                let approval = ApprovalRequest {
                    id: approval_id,
                    grant_id: grant.id.clone(),
                    agent_id: agent.id.clone(),
                    agent_token_id,
                    agent_token_prefix,
                    agent_token_label,
                    service_id: service.id.clone(),
                    approver_user_id: vault.owner_user_id.clone(),
                    capability: shown_capability.get().clone(),
                    call_hash: call_hash.clone(),
                    sanitized_args_json: sanitized.to_string(),
                    full_args_enc: Some(full_args_enc),
                    approval_mode,
                    approval_proof_enc: None,
                    status: ApprovalStatus::Pending,
                    decision_scope: None,
                    decided_by_user_id: None,
                    decided_at: None,
                    consumed_at: None,
                    expires_at: now_ms.saturating_add(ttl_ms),
                    created_at: now_ms,
                };
                // 5. Together with its Audit Event, before anyone hears of it.
                let requested = AuditRecord::ApprovalRequested {
                    target,
                    approval: &approval,
                }
                .at(now_ms);
                let url = service.upstream_url.as_deref();
                self.store
                    .create_approval_request_with_audit(&approval, url, requested)
                    .await?;
                drop(ticket_guard);

                // Visible to live streams before any alert or event goes out.
                let hold = register(&approval);

                // 6. Fire-and-forget alerts to every approver of the Vault.
                let approvers = self.approvers(&vault).await?;
                let sanitized_args_preview = args_preview(&sanitized);
                let clip = |slug: &str| slug.chars().take(MAX_SLUG_CHARS).collect::<String>();
                let alert = ApprovalAlert {
                    approval_id: approval.id.to_string(),
                    agent_slug: clip(&agent.slug),
                    agent_token_id: approval.agent_token_id.as_ref().map(ToString::to_string),
                    agent_token_prefix: approval.agent_token_prefix.clone(),
                    agent_token_label: approval.agent_token_label.clone(),
                    vault_slug: clip(&vault.slug),
                    service_slug: clip(&service.slug),
                    preview_truncated: sanitized_args_preview != canonical_args
                        || *shown_capability.get() != capability,
                    has_hidden_chars: mast_policy::inspect_call(&capability, args.value())
                        .has_warnings,
                    capability: shown_capability.get().clone(),
                    sanitized_args_preview,
                    call_hash_short: call_hash_hex[..12].to_string(),
                    vault_locked: self.vault_is_locked(&vault),
                    review_url: self.config.review_url(&approval.id),
                    expires_at: approval.expires_at,
                    quick_actions: None,
                };
                for user_id in &approvers {
                    self.dispatch_alerts(user_id, &vault, &approval, &alert, now_ms)
                        .await;
                }
                // No subscribers is fine.
                let _ = self.stream_tx.send(ApprovalStreamEvent {
                    approval_id: approval.id.clone(),
                    vault_id: vault.id.clone(),
                    approver_user_ids: approvers,
                    action: ApprovalStreamAction::Created,
                });
                (approval, hold)
            }
        };

        // 7. Hold the call open for an inline decision.
        let started = Instant::now();
        let hold_ms = hold_until(&approval) - mast_core::now_ms();
        let deadline = started
            + Duration::from_millis(hold_ms.max(0).unsigned_abs()).min(self.config.hold_window);
        let decided = loop {
            if !may_hold {
                break None;
            }
            match tokio::time::timeout_at(deadline, events.recv()).await {
                Ok(Ok(event)) if event.approval_id == approval.id => {
                    break Some((event.status, event.decision_scope, event.decided_at));
                }
                Ok(Ok(_)) => continue,
                // Missed events, the end of the hold window, or no more events: only the
                // stored request tells what happened. It also ends without any event, when its
                // Service moves.
                lagged_or_over => {
                    let stored = self.store.get_approval_summary(&approval.id).await?;
                    let Some(stored) = stored.map(|summary| summary.request) else {
                        break Some((ApprovalStatus::Expired, None, now_ms));
                    };
                    // An expired request stays `pending` in the store.
                    let expired = stored.expires_at <= mast_core::now_ms().max(now_ms);
                    if stored.status != ApprovalStatus::Pending || expired {
                        break Some((
                            stored.status,
                            stored.decision_scope,
                            stored.decided_at.unwrap_or(now_ms),
                        ));
                    }
                    let lagged = matches!(
                        lagged_or_over,
                        Ok(Err(broadcast::error::RecvError::Lagged(_)))
                    );
                    if !lagged {
                        break None;
                    }
                }
            }
        };
        if let Some((status, scope, decided_at)) = decided {
            let denied = |reason: &str, cooldown_until| JitOutcome::Denied {
                reason: reason.into(),
                cooldown_until,
                approval_id: Some(approval.id.clone()),
            };
            return Ok(match status {
                ApprovalStatus::Approved => {
                    // Only named here. Whoever runs the call spends it, after rechecking what
                    // may have changed during the hold.
                    let at = mast_core::now_ms().max(now_ms);
                    let leases = self
                        .store
                        .list_active_leases(&grant.id, &capability, at)
                        .await?;
                    let lease = leases
                        .into_iter()
                        .find(|lease| lease.approval_request_id == approval.id);
                    if lease.is_none() && scope != Some(DecisionScope::PromoteAllow) {
                        denied("approved lease is no longer available", None)
                    } else {
                        JitOutcome::ApprovedInline {
                            approval_id: approval.id,
                            lease_id: lease.map(|lease| lease.id),
                        }
                    }
                }
                ApprovalStatus::Denied => denied(
                    "denied by vault approver",
                    (cooldown_ms > 0).then(|| decided_at + cooldown_ms),
                ),
                ApprovalStatus::Consumed => denied("approved lease is no longer available", None),
                ApprovalStatus::Pending | ApprovalStatus::Expired => {
                    denied("approval request expired or was cancelled", None)
                }
            });
        }

        let review_path = review_path(&approval.id);
        let retry_hint = format!(
            "Approval is pending. Ask a vault approver to review {}; after approval, retry the \
             identical call (same tool and arguments) before the request expires. Changing any \
             argument requires a new approval.",
            self.config.review_url(&approval.id)
        );
        Ok(JitOutcome::PendingTicket(PendingApproval {
            approval_id: approval.id,
            review_path,
            expires_at: approval.expires_at,
            retry_hint,
        }))
    }

    /// Applies an authenticated User's decision to a pending Approval Request.
    pub async fn decide_approval(
        &self,
        input: DecideInput,
        now_ms: i64,
    ) -> MastResult<DecideOutput> {
        // 1. Load + authorize (fail closed; don't reveal other Users' requests).
        let approval = self
            .store
            .get_approval_request(&input.approval_id)
            .await?
            .ok_or_else(|| MastError::NotFound("approval request not found".into()))?;
        let grant = self
            .store
            .get_grant_by_id(&approval.grant_id)
            .await?
            .ok_or_else(|| MastError::NotFound("grant not found".into()))?;
        let service = self
            .store
            .get_service_by_id(&approval.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("service not found".into()))?;
        let vault = self
            .store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("vault not found".into()))?;
        let is_approver = self
            .store
            .get_vault_member(&vault.id, &input.approver_user_id)
            .await?
            .is_some_and(|member| member.role.can_approve());
        if !is_approver {
            return Err(MastError::Forbidden(
                "only a vault owner or editor may decide this approval request".into(),
            ));
        }

        if approval.status != ApprovalStatus::Pending || approval.expires_at <= now_ms {
            return Err(already_decided());
        }
        let approving = input.decision != DecisionAction::Deny;
        if let DecisionAction::ApproveLease { ttl_seconds } = input.decision
            && !(1..=MAX_LEASE_TTL_SECONDS).contains(&ttl_seconds)
        {
            return Err(MastError::Validation(format!(
                "lease ttl_seconds must be between 1 and {MAX_LEASE_TTL_SECONDS}"
            )));
        }
        if approving && !service.enabled {
            return Err(MastError::ServiceDisabled("service is disabled".into()));
        }
        if approving
            && (grant.revoked_at.is_some() || grant.expires_at.is_some_and(|e| e <= now_ms))
        {
            return Err(MastError::Forbidden("grant is no longer active".into()));
        }

        let (reviewed, current_rules) = if approving {
            let (reviewed, exact_args) = self.reviewed_call_with_args(&approval)?;
            let current_rules = self.store.list_policy_rules(&grant.id).await?;
            let current_mode = mast_policy::effective_ask_mode(
                &grant,
                &current_rules,
                &reviewed.capability,
                &exact_args,
                now_ms,
            );
            // Enforce the stricter of the snapshotted mode and the Grant's current matching rule.
            let effective_mode = approval.approval_mode.max(current_mode);
            // Refuse capability-wide Leases and permanent Allow promotion if ANY Ask rule covering
            // this capability (even one constrained to different arguments) forbids broader scope,
            // so a Lease or promoted Allow rule can never shadow a constrained `once`/`once_passkey` rule.
            let capability_restricted_mode = current_rules
                .iter()
                .filter(|rule| {
                    rule.grant_id == grant.id
                        && rule.effect == PolicyEffect::Ask
                        && mast_policy::capability_matches(&rule.capability, &reviewed.capability)
                })
                .map(|rule| rule.approval_mode)
                .max()
                .unwrap_or(ApprovalMode::Any);
            let scope_mode = effective_mode.max(capability_restricted_mode);
            if !scope_mode.allows_broader_scope()
                && matches!(
                    input.decision,
                    DecisionAction::ApproveLease { .. } | DecisionAction::PromoteAllow
                )
            {
                return Err(MastError::Forbidden(format!(
                    "Policy Rule approval_mode '{}' permits single-call approval only; leases and allow promotion are disabled",
                    scope_mode.as_str()
                )));
            }
            if effective_mode.requires_passkey_proof() {
                if input.via == DecisionVia::QuickAction {
                    return Err(MastError::Forbidden(
                        "Policy Rule approval_mode 'once_passkey' cannot be approved via notification quick actions"
                            .into(),
                    ));
                }
                if input.passkey_approval.is_none() || input.via != DecisionVia::PasskeyProof {
                    return Err(MastError::Forbidden(
                        "Policy Rule approval_mode 'once_passkey' requires a fresh per-request Passkey assertion"
                            .into(),
                    ));
                }
            }
            if let Some(proof) = &input.passkey_approval {
                if input.decision != DecisionAction::ApproveOnce
                    || input.via != DecisionVia::PasskeyProof
                {
                    return Err(MastError::Validation(
                        "Passkey approval proof is only valid for approve_once".into(),
                    ));
                }
                if proof.expires_at <= now_ms {
                    return Err(already_decided());
                }
            }
            (Some(reviewed), Some(current_rules))
        } else {
            (None, None)
        };

        // 2. Unlock + Approve: verify the password before deciding, but only publish the
        // Vault Key into the keyring once the decision has succeeded.
        let mut pending_unlock = None;
        if approving && self.vault_is_locked(&vault) {
            // Locked by hand: there is no password to unlock it with, only the Unlock action.
            if vault.lock_policy == VaultLockPolicy::AutoUnlock {
                return Err(MastError::VaultLocked(
                    "vault is locked; unlock it before approving".into(),
                ));
            }
            let Some(password) = input.vault_master_password.as_ref() else {
                return Err(MastError::VaultLocked(
                    "vault is locked; provide master password to unlock and approve".into(),
                ));
            };
            match self
                .unlocker
                .unwrap_key(&vault, &input.approver_user_id, password)
                .await
            {
                // Holds off rotations until the decision commits, so publishing cannot fail.
                Ok(key) => pending_unlock = Some(self.unlocker.prepare(key).await?),
                Err(error) => {
                    self.store
                        .append_audit_event(
                            AuditRecord::VaultUnlockFailedForApproval {
                                by: &input.approver_user_id,
                                vault: &vault,
                                approval: &approval,
                            }
                            .at(now_ms),
                        )
                        .await?;
                    return Err(match error {
                        UnlockError::WrongPassword => {
                            MastError::Unauthorized("invalid vault password".into())
                        }
                        UnlockError::NoKeyWrapper => {
                            MastError::VaultLocked("vault has no master password wrapper".into())
                        }
                        UnlockError::Other(error) => error,
                    });
                }
            }
        }

        // Read before committing: nothing after the commit may report a failure.
        let approvers = self.approvers(&vault).await?;

        // Serialize against Vault Lock / Panic Lock: if an already-unlocked Vault was
        // locked while we awaited above, refuse with VaultLocked instead of committing
        // a Lease after Panic Lock cleared active Leases.
        let lock_guard = if approving && pending_unlock.is_none() {
            let guard = self.unlocker.acquire_key_lock().await;
            if self.vault_is_locked(&vault) {
                return Err(MastError::VaultLocked(
                    "vault was locked before approval could commit".into(),
                ));
            }
            Some(guard)
        } else {
            None
        };

        // Only the verified envelope has the exact capability.
        let exact_capability = reviewed
            .as_ref()
            .map_or(String::new(), |reviewed| reviewed.capability.clone());

        // 3. Decide, materialize the decision, and audit it in one transaction.
        let new_lease = |call_hash, remaining_uses, expires_at| {
            Box::new(EphemeralLease {
                id: LeaseId::new(),
                approval_request_id: approval.id.clone(),
                grant_id: approval.grant_id.clone(),
                capability: exact_capability.clone(),
                call_hash,
                remaining_uses,
                expires_at,
                revoked_at: None,
                created_at: now_ms,
            })
        };
        let once_expires_at = input
            .passkey_approval
            .as_ref()
            .map_or(now_ms + ONCE_LEASE_WINDOW_MS, |p| p.expires_at);
        let once_lease = || new_lease(Some(approval.call_hash.clone()), Some(1), once_expires_at);
        let (approval_proof_enc, passkey_use) = match input.passkey_approval {
            Some(proof) => (
                Some(proof.approval_proof_enc),
                Some(Box::new(proof.passkey_use)),
            ),
            None => (None, None),
        };
        let approved = |reviewed,
                        scope,
                        lease,
                        promoted_rule,
                        expected_rules,
                        approval_proof_enc,
                        passkey_use| ApprovalOutcome::Approved {
            reviewed: Box::new(reviewed),
            scope,
            lease,
            upstream_url: service.upstream_url.clone(),
            promoted_rule,
            expected_rules,
            approval_proof_enc,
            passkey_use,
        };
        let outcome = match (input.decision, reviewed) {
            (DecisionAction::Deny, _) | (_, None) => ApprovalOutcome::Denied,
            (DecisionAction::ApproveOnce, Some(reviewed)) => approved(
                reviewed,
                DecisionScope::Once,
                once_lease(),
                None,
                current_rules,
                approval_proof_enc,
                passkey_use,
            ),
            (DecisionAction::ApproveLease { ttl_seconds }, Some(reviewed)) => approved(
                reviewed,
                DecisionScope::Lease,
                new_lease(None, None, now_ms + ttl_seconds * 1000),
                None,
                current_rules,
                None,
                None,
            ),
            (DecisionAction::PromoteAllow, Some(reviewed)) => approved(
                reviewed,
                DecisionScope::PromoteAllow,
                once_lease(),
                Some(Box::new(PolicyRule {
                    id: PolicyRuleId::new(),
                    grant_id: grant.id.clone(),
                    // The Agent chose this name: allow it literally, never as a wildcard.
                    capability: mast_policy::escape_capability(&exact_capability),
                    effect: PolicyEffect::Allow,
                    approval_mode: ApprovalMode::Any,
                    constraints_json: "{}".into(),
                    priority: 0,
                    created_at: now_ms,
                    updated_at: now_ms,
                })),
                current_rules,
                None,
                None,
            ),
        };
        let approved = match &outcome {
            ApprovalOutcome::Approved { scope, lease, .. } => Some((*scope, &lease.id)),
            ApprovalOutcome::Denied => None,
        };
        let lease_id = approved.map(|(_, lease)| lease.clone());
        let vault_unlocked = pending_unlock.is_some();
        let mut audit_events = Vec::new();
        if vault_unlocked {
            audit_events.push(
                AuditRecord::VaultUnlockedForApproval {
                    by: &input.approver_user_id,
                    vault: &vault,
                    approval: &approval,
                }
                .at(now_ms),
            );
        }
        audit_events.push(
            AuditRecord::ApprovalDecided {
                by: &input.approver_user_id,
                vault: &vault,
                approval: &approval,
                approved,
                vault_unlocked,
                via: input.via,
            }
            .at(now_ms),
        );
        let decision = ApprovalDecision {
            approval_id: approval.id.clone(),
            decided_by: input.approver_user_id.clone(),
            outcome,
            audit_events,
            now_ms,
        };

        // 4. From here on a disconnecting client must not matter: once the decision is stored,
        // its Vault Key is published and its waiters are woken.
        let store = Arc::clone(&self.store);
        let (events_tx, stream_tx) = (self.events_tx.clone(), self.stream_tx.clone());
        let woken_lease = lease_id.clone();
        let decided = tokio::spawn(async move {
            let _lock_guard = lock_guard;
            let decided = store
                .decide_approval_request(decision)
                .await?
                .ok_or_else(already_decided)?;
            // Only a committed decision publishes the Vault Key.
            if let Some(unlock) = pending_unlock {
                unlock.publish();
            }
            // No receivers is fine.
            let _ = events_tx.send(ApprovalBroadcastEvent {
                approval_id: decided.id.clone(),
                approver_user_id: decided.approver_user_id.clone(),
                status: decided.status,
                decision_scope: decided.decision_scope,
                lease_id: woken_lease,
                decided_at: decided.decided_at.unwrap_or(now_ms),
            });
            let _ = stream_tx.send(ApprovalStreamEvent {
                approval_id: decided.id.clone(),
                vault_id: vault.id,
                approver_user_ids: approvers,
                action: ApprovalStreamAction::Decided,
            });
            MastResult::Ok(decided)
        })
        .await
        .map_err(|_| MastError::Internal("approval decision failed".into()))??;

        Ok(DecideOutput {
            approval: decided,
            lease_id,
            vault_unlocked,
        })
    }

    /// Whether the Vault Key is absent, whatever the lock policy: an `auto_unlock` Vault can be
    /// locked by hand, too.
    fn vault_is_locked(&self, vault: &Vault) -> bool {
        !self.unlocker.keyring().is_unlocked(&vault.id)
    }

    /// What the approver of `approval` was shown. Fails if they cannot have seen the exact
    /// arguments: then only denying is left.
    fn reviewed_call_with_args(
        &self,
        approval: &ApprovalRequest,
    ) -> MastResult<(ReviewedCall, Value)> {
        let Some(full_args_enc) = approval.full_args_enc.clone() else {
            return Err(MastError::Conflict(
                "the exact arguments of this request are not available, so it can only be \
                 denied; have the Agent retry the call"
                    .into(),
            ));
        };
        let call = open_call(&self.config.channel_enc_key, approval)
            .and_then(|call| call.ok_or_else(|| MastError::Internal("no arguments".into())))
            .map_err(|error| {
                tracing::error!(%error, "refused to approve");
                MastError::Conflict(
                    "the arguments of this request failed their integrity check, so it can only \
                     be denied"
                        .into(),
                )
            })?;
        let args = call.args.value().clone();
        Ok((
            ReviewedCall {
                capability: call.capability,
                call_hash: approval.call_hash.clone(),
                full_args_enc,
            },
            args,
        ))
    }

    async fn dispatch_alerts(
        &self,
        user_id: &UserId,
        vault: &Vault,
        approval: &ApprovalRequest,
        alert: &ApprovalAlert,
        now_ms: i64,
    ) {
        let channels = match self
            .store
            .list_notification_channels_for_user(user_id)
            .await
        {
            Ok(channels) => channels,
            Err(error) => {
                tracing::warn!(%error, "failed to list notification channels");
                return;
            }
        };
        for channel in channels.into_iter().filter(|c| c.enabled) {
            let mut config = match decrypt_channel_config(&self.config.channel_enc_key, &channel) {
                Ok(config) => config,
                Err(error) => {
                    tracing::warn!(channel_id = %channel.id, %error, "undecryptable notification channel");
                    let _ = self
                        .store
                        .append_audit_event(
                            AuditRecord::ChannelDeliveryFailed {
                                recipient: user_id,
                                channel: &channel.id,
                                approval: &approval.id,
                                failure: NotificationFailure::ChannelUnreadable,
                            }
                            .at(now_ms),
                        )
                        .await;
                    continue;
                }
            };
            let store = Arc::clone(&self.store);
            let dispatcher = Arc::clone(&self.dispatcher);
            let unlocker = Arc::clone(&self.unlocker);
            let mut alert = alert.clone();
            let user_id = user_id.clone();
            let approval_id = approval.id.clone();
            let quick = (config.allows_quick_actions()
                && crate::notify::is_quick_action_safe_url(&self.config.public_base_url))
            .then(|| {
                (
                    ApprovalRequest {
                        full_args_enc: None,
                        approval_proof_enc: None,
                        ..approval.clone()
                    },
                    vault.clone(),
                    self.config.quick_decide_url(),
                )
            });
            tokio::spawn(async move {
                if let Some((approval, vault, url)) = quick {
                    // Vaults are locked under this guard, so no `approve_once` token is minted
                    // for a Vault that was locked meanwhile.
                    let guard = unlocker.acquire_key_lock().await;
                    alert.vault_locked = !unlocker.keyring().is_unlocked(&vault.id);
                    let minted = mint_quick_actions(
                        &*store,
                        &approval,
                        &user_id,
                        url,
                        alert.allows_approve_once()
                            && !approval.approval_mode.requires_passkey_proof(),
                        now_ms,
                    )
                    .await;
                    drop(guard);
                    match minted {
                        Ok(Some(tokens)) => alert.quick_actions = Some(tokens),
                        // Decided already: there is nothing to alert about.
                        Ok(None) => return,
                        // The alert still links to the review page.
                        Err(error) => {
                            tracing::warn!(channel_id = %channel.id, %error, "quick action tokens unavailable");
                        }
                    }
                }
                let egress_checked = config.revoke_stale_egress(&*store, &user_id).await;
                // Whatever held this up, a request that expired is no news anymore.
                if alert.expires_at <= mast_core::now_ms() {
                    return;
                }
                let sent = match egress_checked {
                    Ok(()) => dispatcher.send(&config, &alert).await,
                    Err(error) => Err(error),
                };
                // Neither the log nor the Audit Event quotes the dispatcher.
                let failure = match sent {
                    Ok(result) if result.delivered => None,
                    Ok(result) => Some(
                        result
                            .status
                            .map_or(NotificationFailure::Other, NotificationFailure::Refused),
                    ),
                    Err(error) => Some(NotificationFailure::from_error(&error)),
                };
                if let Some(failure) = failure {
                    tracing::warn!(channel_id = %channel.id, %failure, "approval alert delivery failed");
                    let _ = store
                        .append_audit_event(
                            AuditRecord::ChannelDeliveryFailed {
                                recipient: &user_id,
                                channel: &channel.id,
                                approval: &approval_id,
                                failure,
                            }
                            .at(now_ms),
                        )
                        .await;
                }
            });
        }
    }
}

/// Mints this recipient's single-use button tokens, storing only their digests. There is an
/// `approve_once` token only if the alert may offer that button. `None` if the request is no
/// longer pending.
async fn mint_quick_actions<S: Store>(
    store: &S,
    approval: &ApprovalRequest,
    user_id: &UserId,
    url: String,
    approve_once: bool,
    now_ms: i64,
) -> MastResult<Option<QuickActionTokens>> {
    let mint = async |action| {
        let (token, token_hash) = mast_crypto::generate_action_token();
        let stored = store
            .create_approval_action_token(&ApprovalActionToken {
                id: ApprovalActionTokenId::new(),
                token_hash,
                approval_request_id: approval.id.clone(),
                user_id: user_id.clone(),
                action,
                call_hash: approval.call_hash.clone(),
                expires_at: approval.expires_at,
                used_at: None,
                created_at: now_ms,
            })
            .await?;
        MastResult::Ok(stored.then_some(token))
    };
    let mut tokens = QuickActionTokens::default();
    tokens.deny_token = mint(QuickDecisionAction::Deny).await?;
    tokens.deny_url = Some(url.clone());
    if approve_once {
        tokens.approve_once_token = mint(QuickDecisionAction::ApproveOnce).await?;
        tokens.approve_once_url = Some(url);
    }
    let complete =
        tokens.deny_token.is_some() && (tokens.approve_once_token.is_some() || !approve_once);
    Ok(complete.then_some(tokens))
}

fn already_decided() -> MastError {
    MastError::Conflict("Approval request already decided or expired".into())
}

fn validate_request(input: &JitRequestInput, now_ms: i64) -> MastResult<()> {
    let JitRequestInput {
        grant,
        agent,
        service,
        vault,
        ..
    } = input;
    if grant.agent_id != agent.id || grant.service_id != service.id || service.vault_id != vault.id
    {
        return Err(MastError::Validation(
            "grant, agent, service, and vault do not belong together".into(),
        ));
    }
    if grant.revoked_at.is_some() || grant.expires_at.is_some_and(|e| e <= now_ms) {
        return Err(MastError::Forbidden("grant is no longer active".into()));
    }
    if agent.disabled_at.is_some() {
        return Err(MastError::Forbidden("agent is disabled".into()));
    }
    if !service.enabled {
        return Err(MastError::ServiceDisabled("Service is disabled".into()));
    }
    if input.capability.is_empty() {
        return Err(MastError::Validation("capability is required".into()));
    }
    Ok(())
}

/// At most [`ARGS_PREVIEW_MAX_CHARS`] characters, in which hidden ones are escaped: a phone
/// would render them.
fn args_preview(sanitized: &Value) -> String {
    let mut preview = mast_policy::escape_hidden_chars(&canonical_json_string(sanitized));
    if preview.chars().count() > ARGS_PREVIEW_MAX_CHARS {
        preview = preview.chars().take(ARGS_PREVIEW_MAX_CHARS - 1).collect();
        preview.push('…');
    }
    preview
}
