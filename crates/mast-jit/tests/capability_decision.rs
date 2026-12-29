//! The capability decision at its own seam. Most tests script the JIT port, so that access can
//! change at an exact point of the hold; the last ones use the real coordinator.

mod common;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

    async fn decide(&self, jit: &dyn JitApprovalHook, args: Value) -> Decided {
        self.decide_showing(jit, args, None).await
    }

    async fn decide_showing(
        &self,
        jit: &dyn JitApprovalHook,
        args: Value,
        summary_args: Option<&Value>,
    ) -> Decided {
        let check = Check::new(true);
        let prepare = || check.prepare();
        self.decide_with(CredentialUse::Brokered, jit, args, summary_args, prepare)
            .await
    }

    /// The call `{"id": 7}`, as one that MAST runs or that hands the Credential to the Agent.
    async fn decide_as(
        &self,
        credential_use: CredentialUse,
        check: &Check,
        jit: &dyn JitApprovalHook,
    ) -> Decided {
        let args = json!({"id": 7});
        self.decide_with(credential_use, jit, args, None, || check.prepare())
            .await
    }

    async fn decide_with<F>(
        &self,
        credential_use: CredentialUse,
        jit: &dyn JitApprovalHook,
        args: Value,
        summary_args: Option<&Value>,
        prepare: impl Fn() -> F,
    ) -> Decided
    where
        F: Future<Output = Prepared>,
    {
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
            credential_use,
            event_type: EVENT,
            now_ms: now_ms(),
        };
        decide_capability(&*h.store, &h.keyring, jit, &call, prepare)
            .await
            .unwrap()
    }

    /// An approved Lease nobody has claimed: for one exact call, or for the capability.
    async fn lease(&self, exact: Option<&Value>) -> EphemeralLease {
        self.lease_until(exact, now_ms() + 60_000).await
    }

    async fn lease_until(&self, exact: Option<&Value>, expires_at: i64) -> EphemeralLease {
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
            decision_scope: Some(match exact {
                Some(_) => DecisionScope::Once,
                None => DecisionScope::Lease,
            }),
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
            expires_at,
            revoked_at: None,
            created_at: now_ms(),
        };
        h.store.create_lease(&lease, url).await.unwrap();
        lease
    }

    /// Also for a Lease that has expired since: this looks at it as of when it was made.
    async fn assert_unspent(&self, lease: &EphemeralLease) {
        let grant = &self.h.grant.id;
        let made_at = lease.created_at;
        let leases = self.h.store.list_active_leases(grant, CAPABILITY, made_at);
        let leases = leases.await.unwrap();
        let found = leases.iter().find(|found| found.id == lease.id);
        assert_eq!(found.unwrap().remaining_uses, lease.remaining_uses);
    }

    async fn unused_leases(&self) -> usize {
        let grant = &self.h.grant.id;
        let leases = self.h.store.list_active_leases(grant, CAPABILITY, now_ms());
        leases.await.unwrap().len()
    }

    /// The last Audit Event allows the call with `meta` and names the Credential.
    async fn assert_allowed_once(&self, meta: &Value) {
        let events = self.h.store.list_all_audit_events_ordered().await.unwrap();
        let allowed = events
            .iter()
            .filter(|e| e.event_type == EVENT && e.decision == AuditDecision::Allow);
        assert_eq!(allowed.count(), 1);
        let last = events.last().unwrap();
        assert_eq!(last.event_type, EVENT);
        assert_eq!(last.decision, AuditDecision::Allow);
        assert_eq!(last.credential_id, Some(CREDENTIAL.into()));
        assert_eq!(last.sanitized_meta_json, meta.to_string());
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

type Prepared = Result<PreparedCredential<&'static str>, Unprepared>;
type Decided = CapabilityDecision<&'static str>;

const SECRET: &str = "prepared-secret";
const CREDENTIAL: &str = "the-credential";

/// Has a Credential or not, and counts how often it was prepared.
struct Check {
    ready: AtomicBool,
    runs: AtomicUsize,
}

impl Check {
    fn new(ready: bool) -> Self {
        Self {
            ready: ready.into(),
            runs: 0.into(),
        }
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }

    async fn prepare(&self) -> Prepared {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if self.ready.load(Ordering::SeqCst) {
            Ok(PreparedCredential {
                credential_id: Some(CREDENTIAL.into()),
                payload: SECRET,
            })
        } else {
            Err(Unprepared {
                credential_id: Some(CREDENTIAL.into()),
                error: MastError::UpstreamAuth("expired Credential".into()),
            })
        }
    }
}

#[track_caller]
fn denial(decision: Decided) -> Denial {
    match decision {
        CapabilityDecision::Denied(denial) => denial,
        other => panic!("not denied: {other:?}"),
    }
}

#[track_caller]
fn metadata(decision: Decided) -> Value {
    assert!(!format!("{decision:?}").contains(SECRET));
    match decision {
        CapabilityDecision::Allowed(call) => {
            assert_eq!(call.payload, SECRET);
            call.record.metadata()
        }
        other => panic!("not allowed: {other:?}"),
    }
}

/// `Denial` holds errors, which cannot be compared.
fn assert_denied(decision: Decided, expected: &Denial, context: &str) {
    let denial = denial(decision);
    assert_eq!(format!("{denial:?}"), format!("{expected:?}"), "{context}");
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
async fn an_allowed_call_is_recorded_with_its_credential() {
    let world = World::new(&[PolicyEffect::Ask, PolicyEffect::Allow]).await;
    let jit = Script::new(approved(None), async || {});
    let meta = metadata(world.decide(&jit, json!({"id": 7})).await);
    assert!(meta["matched_rule_id"].is_string());
    assert_eq!(
        (&meta["lease_id"], &meta["approval_id"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(jit.asked(), 0);
    world.assert_allowed_once(&meta).await;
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
    assert_denied(other, &refused, "");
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

    assert_denied(world.decide(&jit, args).await, &refused, "");
    assert_eq!(jit.asked(), 2);
}

#[tokio::test]
async fn a_locked_vault_asks_instead_of_using_a_lease() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    world.lease(None).await;
    world.h.keyring.lock(&world.h.vault.id);
    let pending = JitResolution::Pending(PendingApproval {
        approval_id: "ticket".into(),
        review_path: "/approve/ticket".into(),
        expires_at: 12,
        retry_hint: "later".into(),
    });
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum During {
    Nothing,
    RuleAllows,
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
    /// Whether it ends every earlier Lease, and none can be made afterwards.
    fn takes_leases_along(self) -> bool {
        matches!(
            self,
            Self::AgentDeleted | Self::ServiceDeleted | Self::EndpointChanged
        )
    }

    async fn happen(self, world: &World) {
        let h = &world.h;
        let (mut service, mut grant) = (h.service.clone(), h.grant.clone());
        match self {
            Self::Nothing => {}
            Self::RuleAllows => world.rules(&[PolicyEffect::Allow]).await,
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
        let jit = Approver::new(&world, during);
        let decision = world.decide(&jit, json!({"id": 7})).await;
        let lease = jit.lease();
        let events = world.events().await;
        let Some(expected) = expected else {
            let meta = metadata(decision);
            assert_eq!(meta["approval_id"], lease.approval_request_id.as_str());
            assert_eq!(meta["lease_id"], lease.id.as_str());
            assert_eq!(world.unused_leases().await, 0);
            world.assert_allowed_once(&meta).await;
            continue;
        };
        if !during.takes_leases_along() {
            assert_eq!(world.unused_leases().await, 1, "{during:?}");
            let request = world
                .h
                .store
                .get_approval_request(&lease.approval_request_id);
            let request = request.await.unwrap().unwrap();
            assert_eq!(request.status, ApprovalStatus::Approved, "{during:?}");
        }
        assert_denied(decision, &expected, &format!("{during:?}"));
        // On record with the approval that was not enough.
        assert_eq!(events.len(), 1, "{during:?}");
        let (event_type, audited, meta) = &events[0];
        let token_lapsed = matches!(expected, Denial::TokenLapsed);
        let expected_type = if token_lapsed { "auth.denied" } else { EVENT };
        assert_eq!(event_type, expected_type, "{during:?}");
        assert_eq!(*audited, AuditDecision::Deny, "{during:?}");
        let approval = lease.approval_request_id.as_str();
        assert_eq!(meta["approval_id"], approval, "{during:?}");
    }
}

/// What an approval says about the Lease that it left for the held call.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Names {
    Own,
    Unknown,
    Nothing,
}

/// Approves the call with a Lease for exactly it, after something else happened.
struct Approver<'a> {
    world: &'a World,
    during: During,
    names: Names,
    expires_at: Option<i64>,
    made: Mutex<Option<EphemeralLease>>,
}

impl<'a> Approver<'a> {
    fn new(world: &'a World, during: During) -> Self {
        Self {
            world,
            during,
            names: Names::Own,
            expires_at: None,
            made: Mutex::default(),
        }
    }

    /// The one it made.
    fn lease(&self) -> EphemeralLease {
        self.made.lock().unwrap().clone().expect("asked")
    }
}

#[async_trait::async_trait]
impl JitApprovalHook for Approver<'_> {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let early = self.during.takes_leases_along();
        if !early {
            self.during.happen(self.world).await;
        }
        let expires_at = self.expires_at.unwrap_or_else(|| now_ms() + 60_000);
        let lease = self.world.lease_until(Some(ctx.args.value()), expires_at);
        let lease = lease.await;
        if early {
            self.during.happen(self.world).await;
        }
        *self.made.lock().unwrap() = Some(lease.clone());
        Ok(JitResolution::Approved {
            approval_id: lease.approval_request_id,
            lease_id: match self.names {
                Names::Own => Some(lease.id),
                Names::Unknown => Some(LeaseId::new()),
                Names::Nothing => None,
            },
        })
    }
}

#[tokio::test]
async fn an_approval_never_spends_a_lease_it_does_not_name() {
    for names in [Names::Unknown, Names::Nothing] {
        for promoted in [false, true] {
            let world = World::new(&[PolicyEffect::Ask]).await;
            let jit = Approver {
                names,
                ..Approver::new(
                    &world,
                    if promoted {
                        During::RuleAllows
                    } else {
                        During::Nothing
                    },
                )
            };
            let decision = world.decide(&jit, json!({"id": 7})).await;
            if promoted {
                // Runs on the new rule, not on the approval.
                assert_eq!(metadata(decision)["lease_id"], Value::Null);
            } else {
                assert!(matches!(denial(decision), Denial::Approval { .. }));
            }
            // It would have matched the call.
            assert_eq!(world.unused_leases().await, 1, "{names:?} {promoted}");
        }
    }
}

const USES: [CredentialUse; 2] = [CredentialUse::Brokered, CredentialUse::Disclosed];

#[tokio::test]
async fn a_call_without_a_credential_keeps_its_lease_for_a_retry() {
    for credential_use in USES {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let lease = world.lease(Some(&json!({"id": 7}))).await;
        let check = Check::new(false);
        let failed = world
            .decide_as(credential_use, &check, &RejectAskJitHook)
            .await;
        let denial = denial(failed);
        assert!(
            matches!(
                denial,
                Denial::CredentialUnavailable(MastError::UpstreamAuth(_))
            ),
            "{denial:?}"
        );
        assert_eq!((world.unused_leases().await, check.runs()), (1, 1));
        let events = world.h.store.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, AuditDecision::Deny);
        assert_eq!(events[0].credential_id, Some(CREDENTIAL.into()));
        let meta: Value = serde_json::from_str(&events[0].sanitized_meta_json).unwrap();
        assert_eq!(meta["credential_error"], "upstream_auth_failed");
        assert_eq!(meta["lease_id"], Value::Null);

        check.ready.store(true, Ordering::SeqCst);
        let retried = world
            .decide_as(credential_use, &check, &RejectAskJitHook)
            .await;
        let meta = metadata(retried);
        assert_eq!(meta["lease_id"], lease.id.as_str());
        // Prepared once for this attempt: what was checked is what is used.
        assert_eq!((world.unused_leases().await, check.runs()), (0, 2));
        world.assert_allowed_once(&meta).await;
    }
}

#[tokio::test]
async fn an_approved_call_without_a_credential_keeps_its_lease_for_a_retry() {
    for credential_use in USES {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let check = Check::new(false);
        let jit = Approver::new(&world, During::Nothing);
        let failed = world.decide_as(credential_use, &check, &jit).await;
        assert!(matches!(denial(failed), Denial::CredentialUnavailable(_)));
        let lease = jit.lease();
        let (_, decision, meta) = world.events().await.pop().unwrap();
        assert_eq!(decision, AuditDecision::Deny);
        assert_eq!(meta["approval_id"], lease.approval_request_id.as_str());
        assert_eq!((world.unused_leases().await, check.runs()), (1, 1));

        check.ready.store(true, Ordering::SeqCst);
        let retried = world
            .decide_as(credential_use, &check, &RejectAskJitHook)
            .await;
        assert_eq!(metadata(retried)["lease_id"], lease.id.as_str());
    }
}

#[tokio::test]
async fn no_credential_is_prepared_for_a_call_that_may_not_run() {
    for credential_use in USES {
        for effects in [vec![], vec![PolicyEffect::Deny], vec![PolicyEffect::Ask]] {
            let world = World::new(&effects).await;
            let check = Check::new(true);
            let decision = world
                .decide_as(credential_use, &check, &RejectAskJitHook)
                .await;
            denial(decision);
            assert_eq!(check.runs(), 0, "{credential_use:?} {effects:?}");
        }
    }
}

#[tokio::test]
async fn a_lease_only_answers_an_ask_for_a_disclosure() {
    for (effects, permitted) in [(vec![], false), (vec![PolicyEffect::Allow], true)] {
        let world = World::new(&effects).await;
        world.lease(Some(&json!({"id": 7}))).await;
        world.lease(None).await;
        let check = Check::new(true);
        let decision = world
            .decide_as(CredentialUse::Disclosed, &check, &RejectAskJitHook)
            .await;
        if permitted {
            assert_eq!(metadata(decision)["lease_id"], Value::Null);
        } else {
            assert!(matches!(denial(decision), Denial::Policy { .. }));
        }
        assert_eq!(check.runs(), usize::from(permitted));
        assert_eq!(world.unused_leases().await, 2);
    }
}

/// How a Lease that was there goes away before it can be claimed.
#[derive(Clone, Copy, Debug)]
enum Lost {
    UsedByAnotherCall,
    Expired,
}

#[tokio::test]
async fn a_lease_lost_before_its_claim_refuses_a_disclosure_and_asks_for_a_brokered_call() {
    for credential_use in USES {
        for lost in [Lost::UsedByAnotherCall, Lost::Expired] {
            let world = World::new(&[PolicyEffect::Ask]).await;
            let args = json!({"id": 7});
            let expires_at = match lost {
                Lost::UsedByAnotherCall => now_ms() + 60_000,
                Lost::Expired => now_ms() + 400,
            };
            let lease = world.lease_until(Some(&args), expires_at).await;
            let pending = JitResolution::Pending(PendingApproval {
                approval_id: "ticket".into(),
                review_path: "/approve/ticket".into(),
                expires_at: 12,
                retry_hint: "later".into(),
            });
            let jit = Script::new(pending, async || {});
            let check = Check::new(true);
            // Runs right between finding the Lease and claiming it.
            let prepare = async || {
                match lost {
                    Lost::UsedByAnotherCall => {
                        let h = &world.h;
                        let hash = h.call_hash(CAPABILITY, &args);
                        let won = h.store.try_consume_matching_lease(
                            &h.grant.id,
                            CAPABILITY,
                            &hash,
                            now_ms(),
                        );
                        assert_eq!(won.await.unwrap().unwrap().id, lease.id);
                    }
                    Lost::Expired => {
                        let left = u64::try_from(expires_at - now_ms()).unwrap_or(0);
                        tokio::time::sleep(Duration::from_millis(left + 5)).await;
                    }
                }
                check.prepare().await
            };
            let decision = world
                .decide_with(credential_use, &jit, args.clone(), None, prepare)
                .await;
            let context = format!("{credential_use:?} {lost:?}: {decision:?}");
            assert_eq!(check.runs(), 1, "{context}");
            let (_, audited, meta) = world.events().await.pop().unwrap();
            assert_eq!(meta["lease_id"], Value::Null, "{context}");
            if credential_use == CredentialUse::Disclosed {
                assert!(matches!(denial(decision), Denial::Approval { .. }));
                assert_eq!((jit.asked(), audited), (0, AuditDecision::Deny));
            } else {
                let pending = matches!(decision, CapabilityDecision::PendingApproval(_));
                assert!(pending, "{context}");
                assert_eq!((jit.asked(), audited), (1, AuditDecision::Ask));
            }
            if matches!(lost, Lost::Expired) {
                world.assert_unspent(&lease).await;
            }
            let request = world
                .h
                .store
                .get_approval_request(&lease.approval_request_id);
            let request = request.await.unwrap().unwrap();
            assert_eq!(request.status, ApprovalStatus::Approved, "{context}");
        }

        // Without any Lease, both ask.
        let world = World::new(&[PolicyEffect::Ask]).await;
        let jit = Script::new(approved(None), async || {});
        world
            .decide_as(credential_use, &Check::new(true), &jit)
            .await;
        assert_eq!(jit.asked(), 1, "{credential_use:?}");
    }
}

#[tokio::test]
async fn an_approved_lease_that_expires_during_the_preparation_is_not_spent() {
    for credential_use in USES {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let expires_at = now_ms() + 400;
        let jit = Approver {
            expires_at: Some(expires_at),
            ..Approver::new(&world, During::Nothing)
        };
        let check = Check::new(true);
        let prepare = async || {
            let left = u64::try_from(expires_at - now_ms()).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(left + 5)).await;
            check.prepare().await
        };
        let decision = world
            .decide_with(credential_use, &jit, json!({"id": 7}), None, prepare)
            .await;
        assert!(matches!(denial(decision), Denial::Approval { .. }));
        let lease = jit.lease();
        world.assert_unspent(&lease).await;
        let request = world
            .h
            .store
            .get_approval_request(&lease.approval_request_id);
        let request = request.await;
        assert_eq!(request.unwrap().unwrap().status, ApprovalStatus::Approved);
    }
}

#[tokio::test]
async fn diagnostics_never_show_the_resource_of_a_call() {
    const URI: &str = "resource:https://docs.example.com/private/salaries.pdf?key=hunter2-value";
    let world = World::new(&[PolicyEffect::Ask]).await;
    let h = &world.h;
    let args = json!({"uri": URI});
    let context = JitCallContext {
        grant: h.grant.clone(),
        agent: h.agent.clone(),
        service: h.service.clone(),
        vault: h.vault.clone(),
        capability: URI.into(),
        args: CallArgs::new(args.clone()),
        summary_args: Some(args.clone()),
        vault_locked: false,
    };
    for shown in [
        format!("{context:?}"),
        format!("{context:#?}"),
        format!("{:?}", h.input(URI, args)),
    ] {
        for secret in ["private", "salaries", "key=", "hunter2"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(
            shown.contains("resource:https://docs.example.com/"),
            "{shown}"
        );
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
    assert_denied(decision, &expected, "");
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
    world.assert_allowed_once(&meta).await;

    // The Lease was used by that call: the next one has to ask again.
    assert_eq!(world.unused_leases().await, 0);
    let (decision, second) = tokio::join!(
        world.decide(&*h.coordinator, args.clone()),
        decide_when_held(h, &args, DecisionAction::Deny),
    );
    assert_ne!(second.id, request.id);
    assert!(matches!(denial(decision), Denial::Approval { .. }));
}
