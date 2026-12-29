//! The capability decision at its own seam. Most tests script the JIT port, so that access can
//! change at an exact point of the hold; the last ones use the real coordinator.

mod common;

use std::sync::Mutex;
use std::time::Duration;

use common::{Harness, Options, harness};
use mast_core::*;
use mast_jit::*;
use mast_store::*;
use serde_json::{Value, json};

const CAPABILITY: &str = "delete_dns";
const EVENT: &str = "test.capability_call";

/// Runs `during` as the hold, then answers with `resolution`.
struct Script<F> {
    during: F,
    resolution: JitResolution,
    asked: Mutex<Vec<JitCallContext>>,
}

impl<F> Script<F> {
    fn new(resolution: JitResolution, during: F) -> Self {
        Self {
            during,
            resolution,
            asked: Mutex::default(),
        }
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl<F, R> JitApprovalHook for Script<F>
where
    F: Fn() -> R + Send + Sync,
    R: Future<Output = ()> + Send,
{
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        self.asked.lock().unwrap().push(ctx);
        (self.during)().await;
        Ok(self.resolution.clone())
    }
}

fn approved(lease_id: Option<LeaseId>) -> JitResolution {
    JitResolution::Approved {
        approval_id: "approval".into(),
        lease_id,
    }
}

struct World {
    h: Harness,
    token: SecretString,
    token_id: AgentTokenId,
}

impl World {
    /// With one Policy Rule per effect for the capability. Nothing else is permitted.
    async fn new(effects: &[PolicyEffect]) -> Self {
        let mut h = harness(Options {
            hold_window: Duration::from_secs(10),
            ..Options::default()
        })
        .await;
        h.grant.unknown_tool_action = UnknownToolAction::Deny;
        h.store.update_grant(&h.grant).await.unwrap();
        let generated = mast_crypto::generate_agent_token();
        let token_id = AgentTokenId::new();
        let token = AgentToken {
            id: token_id.clone(),
            agent_id: h.agent.id.clone(),
            label: "test".into(),
            token_prefix: generated.prefix,
            token_hash: generated.hash,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: now_ms(),
        };
        h.store.create_agent_token(&token).await.unwrap();
        let world = Self {
            h,
            token: generated.plaintext,
            token_id,
        };
        world.rules(effects).await;
        world
    }

    async fn rules(&self, effects: &[PolicyEffect]) {
        let rules: Vec<_> = effects
            .iter()
            .map(|effect| PolicyRule {
                id: PolicyRuleId::new(),
                grant_id: self.h.grant.id.clone(),
                capability: CAPABILITY.into(),
                effect: *effect,
                constraints_json: "{}".into(),
                priority: 0,
                created_at: now_ms(),
                updated_at: now_ms(),
            })
            .collect();
        let store = &self.h.store;
        store
            .replace_policy_rules(&self.h.grant.id, &rules)
            .await
            .unwrap();
    }

    async fn decide(&self, jit: &dyn JitApprovalHook, args: Value) -> CapabilityDecision {
        self.decide_showing(jit, args, None).await
    }

    async fn decide_showing(
        &self,
        jit: &dyn JitApprovalHook,
        args: Value,
        summary_args: Option<&Value>,
    ) -> CapabilityDecision {
        let h = &self.h;
        let call = CapabilityCall {
            token: &self.token,
            agent: &h.agent,
            vault: &h.vault,
            service: &h.service,
            grant: &h.grant,
            capability: CAPABILITY,
            args: &CallArgs::new(args),
            summary_args,
            event_type: EVENT,
            now_ms: now_ms(),
        };
        decide_capability(&*h.store, &h.keyring, jit, &call)
            .await
            .unwrap()
    }

    /// An approved Lease nobody has claimed: for one exact call, or for the capability.
    async fn lease(&self, exact: Option<&Value>) -> EphemeralLease {
        let h = &self.h;
        let call_hash = h.call_hash(CAPABILITY, exact.unwrap_or(&json!({})));
        let approval = ApprovalRequest {
            id: ApprovalRequestId::new(),
            grant_id: h.grant.id.clone(),
            agent_id: h.agent.id.clone(),
            service_id: h.service.id.clone(),
            approver_user_id: h.user.id.clone(),
            capability: CAPABILITY.into(),
            call_hash: call_hash.clone(),
            sanitized_args_json: "{}".into(),
            full_args_enc: None,
            status: ApprovalStatus::Approved,
            decision_scope: Some(DecisionScope::Once),
            decided_by_user_id: Some(h.user.id.clone()),
            decided_at: Some(now_ms()),
            consumed_at: None,
            expires_at: now_ms() + 60_000,
            created_at: now_ms(),
        };
        let url = h.service.upstream_url.as_deref();
        h.store
            .create_approval_request(&approval, url)
            .await
            .unwrap();
        let lease = EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: approval.id,
            grant_id: h.grant.id.clone(),
            capability: CAPABILITY.into(),
            call_hash: exact.map(|_| call_hash),
            remaining_uses: exact.map(|_| 1),
            expires_at: now_ms() + 60_000,
            revoked_at: None,
            created_at: now_ms(),
        };
        h.store.create_lease(&lease, url).await.unwrap();
        lease
    }

    async fn unused_leases(&self) -> usize {
        let grant = &self.h.grant.id;
        let leases = self.h.store.list_active_leases(grant, CAPABILITY, now_ms());
        leases.await.unwrap().len()
    }

    /// The Audit Events so far: type, decision and metadata.
    async fn events(&self) -> Vec<(String, AuditDecision, Value)> {
        let events = self.h.store.list_all_audit_events_ordered().await.unwrap();
        assert!(mast_crypto::verify_audit_chain(&events).valid);
        events
            .into_iter()
            .map(|event| {
                let meta = serde_json::from_str(&event.sanitized_meta_json).unwrap();
                (event.event_type, event.decision, meta)
            })
            .collect()
    }
}

fn denial(decision: CapabilityDecision) -> Denial {
    match decision {
        CapabilityDecision::Denied(denial) => denial,
        other => panic!("not denied: {other:?}"),
    }
}

fn metadata(decision: CapabilityDecision) -> Value {
    match decision {
        CapabilityDecision::Allowed(record) => record.metadata(),
        other => panic!("not allowed: {other:?}"),
    }
}

#[tokio::test]
async fn an_explicit_deny_wins_over_leases_without_using_or_asking() {
    let world = World::new(&[PolicyEffect::Allow, PolicyEffect::Ask, PolicyEffect::Deny]).await;
    let args = json!({"id": 7});
    world.lease(Some(&args)).await;
    world.lease(None).await;
    let jit = Script::new(approved(None), async || {});
    let decision = world.decide(&jit, args).await;
    assert!(matches!(denial(decision), Denial::Policy { .. }));
    assert_eq!((world.unused_leases().await, jit.asked()), (2, 0));
    let events = world.events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].0.as_str(), events[0].1),
        (EVENT, AuditDecision::Deny)
    );
    assert!(events[0].2["matched_rule_id"].is_string());
}

#[tokio::test]
async fn what_no_rule_mentions_is_denied_without_asking() {
    let world = World::new(&[]).await;
    let jit = Script::new(approved(None), async || {});
    let decision = world.decide(&jit, json!({})).await;
    assert!(matches!(denial(decision), Denial::Policy { .. }));
    assert_eq!(jit.asked(), 0);
}

/// Architecture §4.3: only an explicit `deny` comes before a Lease.
#[tokio::test]
async fn a_ttl_lease_stands_in_for_a_missing_rule() {
    let world = World::new(&[]).await;
    let lease = world.lease(None).await;
    for id in [7, 8] {
        let decision = world.decide(&RejectAskJitHook, json!({"id": id})).await;
        assert_eq!(metadata(decision)["lease_id"], lease.id.as_str());
    }
    assert_eq!(world.unused_leases().await, 1);
}

#[tokio::test]
async fn an_allowed_call_is_left_for_the_caller_to_record() {
    let world = World::new(&[PolicyEffect::Ask, PolicyEffect::Allow]).await;
    let jit = Script::new(approved(None), async || {});
    let meta = metadata(world.decide(&jit, json!({"id": 7})).await);
    assert!(meta["matched_rule_id"].is_string());
    assert_eq!(
        (&meta["lease_id"], &meta["approval_id"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(jit.asked(), 0);
    assert!(world.events().await.is_empty());
}

#[tokio::test]
async fn an_exact_lease_authorizes_one_use_of_one_call() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    let args = json!({"id": 7});
    let lease = world.lease(Some(&args)).await;
    let refuse = JitResolution::Denied {
        reason: "no".into(),
        cooldown_until: Some(5),
    };
    let jit = Script::new(refuse, async || {});
    let refused = Denial::Approval {
        reason: "no".into(),
        cooldown_until: Some(5),
    };
    // Other arguments neither match the Lease nor use it up.
    let other = world.decide(&jit, json!({"id": 8})).await;
    assert_eq!(denial(other), refused);
    assert_eq!(world.unused_leases().await, 1);

    let meta = metadata(world.decide(&jit, args.clone()).await);
    assert_eq!(meta["lease_id"], lease.id.as_str());
    assert_eq!(meta["approval_id"], lease.approval_request_id.as_str());
    assert_eq!(jit.asked(), 1);
    let approval = world
        .h
        .store
        .get_approval_request(&lease.approval_request_id);
    let approval = approval.await.unwrap().unwrap();
    assert_eq!(approval.status, ApprovalStatus::Consumed);

    assert_eq!(denial(world.decide(&jit, args).await), refused);
    assert_eq!(jit.asked(), 2);
}

#[tokio::test]
async fn a_locked_vault_asks_instead_of_using_a_lease() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    world.lease(None).await;
    world.h.keyring.lock(&world.h.vault.id);
    let pending = JitResolution::Pending {
        approval_id: "ticket".into(),
        review_path: "/approve/ticket".into(),
        expires_at: 12,
        retry_hint: "later".into(),
    };
    let jit = Script::new(pending, async || {});
    let decision = world.decide(&jit, json!({})).await;
    let CapabilityDecision::PendingApproval(ticket) = decision else {
        panic!("{decision:?}");
    };
    assert_eq!(ticket.approval_id.as_str(), "ticket");
    assert_eq!(
        (ticket.review_path.as_str(), ticket.expires_at),
        ("/approve/ticket", 12)
    );
    assert!(jit.asked.lock().unwrap()[0].vault_locked);
    assert_eq!(world.unused_leases().await, 1);
    let events = world.events().await;
    assert_eq!(
        (events[0].0.as_str(), events[0].1),
        (EVENT, AuditDecision::Ask)
    );
    assert_eq!(events[0].2["approval_id"], "ticket");
}

#[derive(Clone, Copy, Debug)]
enum During {
    Nothing,
    ExplicitDeny,
    RuleRemoved,
    GrantRevoked,
    GrantExpired,
    TokenRevoked,
    AgentDeleted,
    ServiceDisabled,
    ServiceDeleted,
    EndpointChanged,
    ConfigChanged,
    VaultLocked,
}

impl During {
    async fn happen(self, world: &World) {
        let h = &world.h;
        let (mut service, mut grant) = (h.service.clone(), h.grant.clone());
        match self {
            Self::Nothing => {}
            Self::ExplicitDeny => world.rules(&[PolicyEffect::Ask, PolicyEffect::Deny]).await,
            Self::RuleRemoved => world.rules(&[]).await,
            Self::GrantRevoked => grant.revoked_at = Some(now_ms()),
            Self::GrantExpired => grant.expires_at = Some(now_ms()),
            Self::TokenRevoked => {
                let revoked = h.store.revoke_agent_token(&world.token_id, now_ms()).await;
                assert!(revoked.unwrap());
            }
            Self::AgentDeleted => assert!(h.store.delete_agent(&h.agent.id).await.unwrap()),
            Self::ServiceDisabled => service.enabled = false,
            Self::ServiceDeleted => assert!(h.store.delete_service(&service.id).await.unwrap()),
            Self::EndpointChanged => service.upstream_url = Some("https://new.example.com".into()),
            Self::ConfigChanged => service.config_json = r#"{"allow_loopback":true}"#.into(),
            Self::VaultLocked => assert!(h.keyring.lock(&h.vault.id)),
        }
        match self {
            Self::GrantRevoked | Self::GrantExpired => h.store.update_grant(&grant).await.unwrap(),
            Self::ServiceDisabled | Self::EndpointChanged | Self::ConfigChanged => {
                h.store.update_service(&service).await.unwrap();
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn an_approval_is_rechecked_against_everything_that_changed_during_the_hold() {
    let policy = |reason: &str| Denial::Policy {
        reason: reason.into(),
    };
    for (during, expected) in [
        (During::Nothing, None),
        (
            During::ExplicitDeny,
            Some(policy("Matched Deny Policy Rule")),
        ),
        (
            During::RuleRemoved,
            Some(policy("Unknown capability denied by Grant")),
        ),
        (During::GrantRevoked, Some(Denial::AccessWithdrawn)),
        (During::GrantExpired, Some(Denial::AccessWithdrawn)),
        (During::TokenRevoked, Some(Denial::TokenLapsed)),
        (During::AgentDeleted, Some(Denial::TokenLapsed)),
        (During::ServiceDisabled, Some(Denial::AccessWithdrawn)),
        (During::ServiceDeleted, Some(Denial::AccessWithdrawn)),
        (During::EndpointChanged, Some(Denial::ServiceChanged)),
        (During::ConfigChanged, Some(Denial::ServiceChanged)),
        (During::VaultLocked, Some(Denial::VaultLocked)),
    ] {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let jit = Script::new(approved(None), || during.happen(&world));
        let decision = world.decide(&jit, json!({"id": 7})).await;
        assert_eq!(jit.asked(), 1, "{during:?}");
        let events = world.events().await;
        let Some(expected) = expected else {
            assert_eq!(metadata(decision)["approval_id"], "approval");
            assert!(events.is_empty());
            continue;
        };
        assert_eq!(denial(decision), expected, "{during:?}");
        // On record with the approval that was not enough.
        assert_eq!(events.len(), 1, "{during:?}");
        let (event_type, audited, meta) = &events[0];
        let token_lapsed = expected == Denial::TokenLapsed;
        let expected_type = if token_lapsed { "auth.denied" } else { EVENT };
        assert_eq!(event_type, expected_type, "{during:?}");
        assert_eq!(*audited, AuditDecision::Deny, "{during:?}");
        assert_eq!(meta["approval_id"], "approval", "{during:?}");
    }
}

#[tokio::test]
async fn a_lease_named_by_the_approval_has_to_be_claimable() {
    for named_correctly in [true, false] {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let args = json!({"id": 7});
        let jit = LeasingHook {
            world: &world,
            args: &args,
            named_correctly,
        };
        let decision = world.decide(&jit, args.clone()).await;
        if named_correctly {
            assert!(metadata(decision)["lease_id"].is_string());
            assert_eq!(world.unused_leases().await, 0);
        } else {
            assert!(matches!(denial(decision), Denial::Policy { .. }));
        }
    }
}

/// Approves with a Lease made during the hold, or names one that does not exist.
struct LeasingHook<'a> {
    world: &'a World,
    args: &'a Value,
    named_correctly: bool,
}

#[async_trait::async_trait]
impl JitApprovalHook for LeasingHook<'_> {
    async fn handle_ask(&self, _: JitCallContext) -> MastResult<JitResolution> {
        let lease = self.world.lease(Some(self.args)).await;
        let named = if self.named_correctly {
            lease.id
        } else {
            LeaseId::new()
        };
        Ok(JitResolution::Approved {
            approval_id: lease.approval_request_id,
            lease_id: Some(named),
        })
    }
}

#[tokio::test]
async fn an_adapter_that_cannot_ask_fails_closed() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    let decision = world.decide(&RejectAskJitHook, json!({})).await;
    assert!(matches!(denial(decision), Denial::Approval { .. }));
    let limited = JitResolution::RateLimited {
        reason: "busy".into(),
    };
    let decision = world
        .decide(&Script::new(limited, async || {}), json!({}))
        .await;
    let expected = Denial::RateLimited {
        reason: "busy".into(),
    };
    assert_eq!(denial(decision), expected);
    let events = world.events().await;
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|(_, d, _)| *d == AuditDecision::Deny));
}

/// Waits for the call to be held, then decides on it. Returns the request as it was held.
async fn decide_when_held(h: &Harness, args: &Value, decision: DecisionAction) -> ApprovalRequest {
    let hash = h.call_hash(CAPABILITY, args);
    for _ in 0..500 {
        let found = h
            .store
            .find_pending_approval(&h.grant.id, &hash, now_ms())
            .await
            .unwrap();
        if let Some(found) = found {
            let id = &found.request.id;
            let request = h.store.get_approval_request(id).await.unwrap().unwrap();
            let input = DecideInput {
                approval_id: request.id.clone(),
                approver_user_id: h.user.id.clone(),
                decision,
                via: DecisionVia::Session,
                vault_master_password: None,
            };
            let decided = h.coordinator.decide_approval(input, now_ms()).await;
            decided.unwrap();
            return request;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the call was never held");
}

#[tokio::test]
async fn the_coordinator_approves_exactly_the_held_call_once() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    let h = &world.h;
    let args = json!({"reason": "do not keep this text", "n": 1.0});
    let summary = json!({"reason_length": 21});
    let (decision, request) = tokio::join!(
        world.decide_showing(&*h.coordinator, args.clone(), Some(&summary)),
        decide_when_held(h, &args, DecisionAction::ApproveOnce),
    );
    let meta = metadata(decision);
    assert_eq!(meta["approval_id"], request.id.as_str());
    // Bound to, and shown to the approver as, the exact arguments. Kept only as the summary.
    assert_eq!(request.call_hash, h.call_hash(CAPABILITY, &args));
    let exact = open_call(&h.channel_key, &request).unwrap().unwrap();
    assert_eq!(exact.args.value(), &args);
    assert_eq!(exact.capability, CAPABILITY);
    assert_eq!(request.sanitized_args_json, r#"{"reason_length":21}"#);
    assert_eq!(meta["arguments"], summary);
    assert!(!format!("{:?}", world.events().await).contains("do not keep"));

    // The Lease was used by that call: the next one has to ask again.
    assert_eq!(world.unused_leases().await, 0);
    let (decision, second) = tokio::join!(
        world.decide(&*h.coordinator, args.clone()),
        decide_when_held(h, &args, DecisionAction::Deny),
    );
    assert_ne!(second.id, request.id);
    assert!(matches!(denial(decision), Denial::Approval { .. }));
}
