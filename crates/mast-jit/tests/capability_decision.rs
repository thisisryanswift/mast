//! The capability decision at its own seam. Most tests script the JIT port, so that access can
//! change at an exact point of the hold; the last ones use the real coordinator.

mod common;

use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use common::{Harness, Options, harness};
use mast_core::*;
use mast_jit::*;
use mast_store::*;
use serde_json::{Value, json};

const CAPABILITY: &str = "delete_dns";
const EVENT: &str = "mcp.tool_call";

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

    /// Like [`Self::new`], with an `ask` rule. The granter does not own the Agent, so the Grant
    /// depends on their role in the Vault.
    async fn granted_by_an_editor() -> (Self, VaultMember) {
        let mut world = Self::new(&[]).await;
        let h = &world.h;
        let editor = h.add_member("editor", VaultMemberRole::Editor).await;
        let member = h.store.get_vault_member(&h.vault.id, &editor.id).await;
        world.regrant(&editor.id).await;
        world.rules(&[PolicyEffect::Ask]).await;
        (world, member.unwrap().unwrap())
    }

    /// Replaces the Grant by one from `granter`, without Policy Rules.
    async fn regrant(&mut self, granter: &UserId) {
        let store = &self.h.store;
        assert!(store.delete_grant(&self.h.grant.id).await.unwrap());
        self.h.grant.granted_by_user_id = granter.clone();
        store.create_grant(&self.h.grant).await.unwrap();
    }

    fn rule(&self, effect: PolicyEffect) -> PolicyRule {
        PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: self.h.grant.id.clone(),
            capability: CAPABILITY.into(),
            effect,
            approval_mode: ApprovalMode::Any,
            constraints_json: "{}".into(),
            priority: 0,
            created_at: now_ms(),
            updated_at: now_ms(),
        }
    }

    async fn rules(&self, effects: &[PolicyEffect]) {
        let rules: Vec<_> = effects.iter().map(|effect| self.rule(*effect)).collect();
        let store = &self.h.store;
        store
            .replace_policy_rules(&self.h.grant.id, &rules)
            .await
            .unwrap();
    }

    /// Gives the Agent another token.
    async fn renew_token(&mut self, expires_at: Option<i64>) {
        let generated = mast_crypto::generate_agent_token();
        self.token_id = AgentTokenId::new();
        let token = AgentToken {
            id: self.token_id.clone(),
            agent_id: self.h.agent.id.clone(),
            label: "renewed".into(),
            token_prefix: generated.prefix,
            token_hash: generated.hash,
            expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now_ms(),
        };
        self.h.store.create_agent_token(&token).await.unwrap();
        self.token = generated.plaintext;
    }

    async fn is_unspent(&self, lease: &EphemeralLease) -> bool {
        let grant = &self.h.grant.id;
        let made_at = lease.created_at;
        let leases = self.h.store.list_active_leases(grant, CAPABILITY, made_at);
        let leases = leases.await.unwrap();
        leases.iter().any(|found| found.id == lease.id)
    }

    async fn only_rule(&self) -> PolicyRuleId {
        let rules = self.h.store.list_policy_rules(&self.h.grant.id).await;
        let [rule] = rules.unwrap().try_into().unwrap();
        rule.id
    }

    /// Uses up the Lease for the call `{"id": 7}`, like another call that wins the race.
    async fn spend_lease(&self) {
        let h = &self.h;
        let hash = h.call_hash(CAPABILITY, &json!({"id": 7}));
        let claimed = h.claim(CAPABILITY, &hash, now_ms()).await;
        assert!(claimed.is_some());
    }

    async fn last_event(&self) -> AuditEvent {
        let events = self.h.store.list_all_audit_events_ordered().await;
        events.unwrap().pop().unwrap()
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
        let prepare = check.prepare();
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
        self.decide_with(credential_use, jit, args, None, check.prepare())
            .await
    }

    async fn decide_with(
        &self,
        credential_use: CredentialUse,
        jit: &dyn JitApprovalHook,
        args: Value,
        summary_args: Option<&Value>,
        prepare: impl Future<Output = Prepared>,
    ) -> Decided {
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
            kind: CapabilityKind::McpTool,
            now_ms: now_ms(),
            agent_token: None,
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
            approval_mode: ApprovalMode::Any,
            approval_proof_enc: None,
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
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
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
        approval_id: None,
    };
    let jit = Script::new(refuse, async || {});
    let is_refused = |denial: Denial| {
        let expected = "no";
        matches!(denial, Denial::Approval { reason, cooldown_until: Some(5) } if reason == expected)
    };
    // Other arguments neither match the Lease nor use it up.
    let other = world.decide(&jit, json!({"id": 8})).await;
    assert!(is_refused(denial(other)));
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

    assert!(is_refused(denial(world.decide(&jit, args).await)));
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
    GranterRemoved,
    TokenRevoked,
    AgentDeleted,
    ServiceDisabled,
    ServiceDeleted,
    EndpointChanged,
    ConfigChanged,
    VaultLocked,
    KeysOnly,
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
            Self::GranterRemoved => {
                // A Vault never loses its last owner.
                h.add_member("successor", VaultMemberRole::Owner).await;
                let removed = h.store.remove_vault_member(&h.vault.id, &h.user.id).await;
                assert!(removed.unwrap());
            }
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
            Self::KeysOnly => service.audit_redaction_mode = AuditRedactionMode::KeysOnly,
        }
        match self {
            Self::GrantRevoked | Self::GrantExpired => h.store.update_grant(&grant).await.unwrap(),
            Self::ServiceDisabled
            | Self::EndpointChanged
            | Self::ConfigChanged
            | Self::KeysOnly => {
                h.store.update_service(&service).await.unwrap();
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn an_approval_is_rechecked_against_everything_that_changed_during_the_hold() {
    type Expected = fn(&Denial) -> bool;
    let withdrawn: Expected = |denial| matches!(denial, Denial::AccessWithdrawn);
    let lapsed: Expected = |denial| matches!(denial, Denial::TokenLapsed);
    let changed: Expected = |denial| matches!(denial, Denial::ServiceChanged);
    let locked: Expected = |denial| matches!(denial, Denial::VaultLocked);
    let explicit: Expected = |denial| matches!(denial, Denial::Policy { reason } if reason == "Matched Deny Policy Rule");
    let default: Expected = |denial| {
        matches!(denial, Denial::Policy { reason }
            if reason == "Unknown capability denied by Grant")
    };
    for (during, expected) in [
        (During::Nothing, None),
        (During::ExplicitDeny, Some(explicit)),
        (During::RuleRemoved, Some(default)),
        (During::GrantRevoked, Some(withdrawn)),
        (During::GrantExpired, Some(withdrawn)),
        (During::GranterRemoved, Some(withdrawn)),
        (During::TokenRevoked, Some(lapsed)),
        (During::AgentDeleted, Some(lapsed)),
        (During::ServiceDisabled, Some(withdrawn)),
        (During::ServiceDeleted, Some(withdrawn)),
        (During::EndpointChanged, Some(changed)),
        (During::ConfigChanged, Some(changed)),
        (During::VaultLocked, Some(locked)),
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
        let denial = denial(decision);
        assert!(expected(&denial), "{during:?}: {denial:?}");
        // On record with the approval that was not enough.
        assert_eq!(events.len(), 1, "{during:?}");
        let (event_type, audited, meta) = &events[0];
        let token_lapsed = matches!(denial, Denial::TokenLapsed);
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
                // Runs on the new rule, not on the approval, and says so.
                let meta = metadata(decision);
                assert_eq!(meta["lease_id"], Value::Null);
                assert_eq!(meta["matched_rule_id"], world.only_rule().await.as_str());
                world.assert_allowed_once(&meta).await;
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
            let prepare = async {
                match lost {
                    Lost::UsedByAnotherCall => world.spend_lease().await,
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
                let event = world.last_event().await;
                assert_eq!(event.credential_id, Some(CREDENTIAL.into()), "{context}");
            } else {
                let pending = matches!(decision, CapabilityDecision::PendingApproval(_));
                assert!(pending, "{context}");
                assert_eq!((jit.asked(), audited), (1, AuditDecision::Ask));
                assert!(!jit.asked.lock().unwrap()[0].may_hold, "{context}");
            }
            if matches!(lost, Lost::Expired) {
                world.assert_unspent(&lease).await;
            }
            let request = world
                .h
                .store
                .get_approval_request(&lease.approval_request_id);
            let request = request.await.unwrap().unwrap();
            // Only a call that gets the last use consumes the request, and it does so at once.
            let expected = match lost {
                Lost::UsedByAnotherCall => ApprovalStatus::Consumed,
                Lost::Expired => ApprovalStatus::Approved,
            };
            assert_eq!(request.status, expected, "{context}");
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

/// How a call is about to be authorized when its Policy Rules are replaced.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Path {
    ByRule,
    MatchingLease,
    NamedLease,
}

/// Replacing the Policy Rules revokes the Leases, so the claim fails. The `allow` that was read
/// before must not count anymore.
#[tokio::test]
async fn an_allow_that_is_withdrawn_during_the_preparation_does_not_count() {
    for credential_use in USES {
        for path in [Path::ByRule, Path::MatchingLease, Path::NamedLease] {
            for (after, reason) in [
                (vec![PolicyEffect::Deny], "Matched Deny Policy Rule"),
                (vec![], "Unknown capability denied by Grant"),
            ] {
                let world = World::new(&[match path {
                    Path::NamedLease => PolicyEffect::Ask,
                    _ => PolicyEffect::Allow,
                }])
                .await;
                if path == Path::MatchingLease {
                    world.lease(Some(&json!({"id": 7}))).await;
                }
                let jit = Approver::new(&world, During::RuleAllows);
                let check = Check::new(true);
                let prepare = async {
                    world.rules(&after).await;
                    check.prepare().await
                };
                let decision = world
                    .decide_with(credential_use, &jit, json!({"id": 7}), None, prepare)
                    .await;
                let context = format!("{credential_use:?} {path:?} {after:?}: {decision:?}");
                assert!(
                    matches!(denial(decision), Denial::Policy { reason: got } if got == reason),
                    "{context}"
                );
                assert_eq!((world.unused_leases().await, check.runs()), (0, 1));
                let asked = jit.made.lock().unwrap().is_some();
                assert_eq!(asked, path == Path::NamedLease, "{context}");
                let event = world.last_event().await;
                assert_eq!(event.decision, AuditDecision::Deny, "{context}");
                assert_eq!(event.credential_id, Some(CREDENTIAL.into()), "{context}");
            }
        }
    }
}

/// Also what else a call was authorized on. A Lease outlives most of it, so a claim would not
/// notice.
#[tokio::test]
async fn access_that_is_withdrawn_during_the_preparation_spends_no_lease() {
    for credential_use in USES {
        for path in [Path::ByRule, Path::MatchingLease, Path::NamedLease] {
            for during in [
                During::TokenRevoked,
                During::GrantExpired,
                During::GrantRevoked,
                During::GranterRemoved,
                During::ServiceDisabled,
                During::ConfigChanged,
                During::VaultLocked,
            ] {
                let world = World::new(&[match path {
                    Path::ByRule => PolicyEffect::Allow,
                    _ => PolicyEffect::Ask,
                }])
                .await;
                let lease = match path {
                    Path::MatchingLease => Some(world.lease(Some(&json!({"id": 7}))).await),
                    _ => None,
                };
                let jit = Approver::new(&world, During::Nothing);
                let check = Check::new(true);
                let prepare = async {
                    let prepared = check.prepare().await;
                    during.happen(&world).await;
                    prepared
                };
                let decision = world
                    .decide_with(credential_use, &jit, json!({"id": 7}), None, prepare)
                    .await;
                let context = format!("{credential_use:?} {path:?} {during:?}: {decision:?}");
                let denial = denial(decision);
                let expected = match during {
                    During::TokenRevoked => matches!(denial, Denial::TokenLapsed),
                    During::ConfigChanged => matches!(denial, Denial::ServiceChanged),
                    During::VaultLocked => matches!(denial, Denial::VaultLocked),
                    _ => matches!(denial, Denial::AccessWithdrawn),
                };
                assert!(expected, "{context}");
                assert_eq!(check.runs(), 1, "{context}");

                let made = jit.made.lock().unwrap().clone();
                assert_eq!(made.is_some(), path == Path::NamedLease, "{context}");
                if let Some(lease) = lease.or(made) {
                    world.assert_unspent(&lease).await;
                    let request = world
                        .h
                        .store
                        .get_approval_request(&lease.approval_request_id);
                    let request = request.await.unwrap().unwrap();
                    assert_eq!(request.status, ApprovalStatus::Approved, "{context}");
                }
                let event = world.last_event().await;
                assert_eq!(event.decision, AuditDecision::Deny, "{context}");
                let about_token = matches!(during, During::TokenRevoked);
                let event_type = if about_token { "auth.denied" } else { EVENT };
                assert_eq!(event.event_type, event_type, "{context}");
                assert_eq!(event.credential_id, Some(CREDENTIAL.into()), "{context}");
                let meta: Value = serde_json::from_str(&event.sanitized_meta_json).unwrap();
                assert_eq!(meta["lease_id"], Value::Null, "{context}");
            }
        }
    }
}

/// Runs `call` until `prepared` is set and it was suspended `steps` more times, then `change`
/// while it is suspended, and then the rest of it. The second result is `None` if the call was
/// over before.
async fn interleave<T, C>(
    call: impl Future<Output = T>,
    prepared: &AtomicBool,
    mut steps: usize,
    change: impl Future<Output = C>,
) -> (T, Option<C>) {
    let mut call = pin!(call);
    loop {
        if prepared.load(Ordering::SeqCst) {
            if steps == 0 {
                break;
            }
            steps -= 1;
        }
        let mut polled = false;
        let done = std::future::poll_fn(|cx| {
            if polled {
                // Woken: the next step can begin.
                return Poll::Ready(None);
            }
            polled = true;
            call.as_mut().poll(cx).map(Some)
        });
        if let Some(result) = done.await {
            return (result, None);
        }
    }
    let changed = change.await;
    (call.await, Some(changed))
}

/// The claim of a suspended call can hold the write lock. Then nothing can come before it, and
/// this gives up.
async fn unless_claiming<T>(change: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(Duration::from_millis(200), change)
        .await
        .ok()
}

/// More than any call takes.
const MAX_STEPS: usize = 200;

/// What happens at some point between the preparation and the end of a call.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Meanwhile {
    TokenRevoked,
    TokenExpires,
    GrantExpires,
    /// An approval can leave a new Lease right after the Policy Rules were replaced. It matches
    /// the call, but is newer than the rules that the call was checked against.
    DenyThenNewLease,
    /// Unlike replacing the Policy Rules, this revokes no Lease.
    DenyAppended,
    ServiceDisabled,
    GranterDemoted,
    GranterRemoved,
}

/// Checking everything and claiming the Lease are separate steps. This lets `meanwhile` happen
/// at each point where the call is suspended, one after the other, until the call is over.
async fn at_every_step(credential_use: CredentialUse, path: Path, meanwhile: Meanwhile) {
    let args = json!({"id": 7});
    let (mut world, mut granter) = World::granted_by_an_editor().await;
    let (mut step, mut refused, mut token_ttl) = (0, 0, 80);
    loop {
        assert!(step < MAX_STEPS, "the call never ended");
        // As if nothing had happened. New rules revoke the Leases, too.
        world.rules(&[PolicyEffect::Ask]).await;
        world.h.store.update_grant(&world.h.grant).await.unwrap();
        world
            .h
            .store
            .update_service(&world.h.service)
            .await
            .unwrap();
        world.h.store.upsert_vault_member(&granter).await.unwrap();
        let expires_at = now_ms() + token_ttl;
        let expires = meanwhile == Meanwhile::TokenExpires;
        world.renew_token(expires.then_some(expires_at)).await;

        let matching = match path {
            Path::MatchingLease => Some(world.lease(Some(&args)).await),
            _ => None,
        };
        let jit = Approver::new(&world, During::Nothing);
        let (check, prepared) = (Check::new(true), AtomicBool::new(false));
        let prepare = async {
            prepared.store(true, Ordering::SeqCst);
            check.prepare().await
        };
        let call = world.decide_with(credential_use, &jit, args.clone(), None, prepare);
        // The new Lease, if there is one, and whether the old one was unspent by then.
        let change = async {
            let mut new = None;
            match meanwhile {
                Meanwhile::TokenRevoked => {
                    unless_claiming(During::TokenRevoked.happen(&world)).await?;
                }
                Meanwhile::GrantExpires => {
                    unless_claiming(During::GrantExpired.happen(&world)).await?;
                }
                Meanwhile::TokenExpires => {
                    let left = u64::try_from(expires_at - now_ms()).unwrap_or(0);
                    tokio::time::sleep(Duration::from_millis(left + 5)).await;
                    // Any write tells whether the claim has begun.
                    let unchanged = world.h.store.update_grant(&world.h.grant);
                    unless_claiming(unchanged).await?.unwrap();
                }
                Meanwhile::DenyThenNewLease => {
                    let deny_then_lease = async {
                        world.rules(&[PolicyEffect::Deny]).await;
                        world.lease(Some(&args)).await
                    };
                    new = Some(unless_claiming(deny_then_lease).await?);
                }
                Meanwhile::DenyAppended => {
                    let deny = world.rule(PolicyEffect::Deny);
                    unless_claiming(world.h.store.append_policy_rule(&deny))
                        .await?
                        .unwrap();
                }
                Meanwhile::ServiceDisabled => {
                    unless_claiming(During::ServiceDisabled.happen(&world)).await?;
                }
                Meanwhile::GranterDemoted => {
                    let demoted = VaultMember {
                        role: VaultMemberRole::Member,
                        ..granter.clone()
                    };
                    unless_claiming(world.h.store.upsert_vault_member(&demoted))
                        .await?
                        .unwrap();
                }
                Meanwhile::GranterRemoved => {
                    let (vault, user) = (&granter.vault_id, &granter.user_id);
                    let removed = world.h.store.remove_vault_member(vault, user);
                    assert!(unless_claiming(removed).await?.unwrap());
                }
            }
            let old = matching.clone().unwrap_or_else(|| jit.lease());
            Some((new, world.is_unspent(&old).await))
        };
        let (decision, changed) = interleave(call, &prepared, step, change).await;
        let context = format!("{credential_use:?} {path:?} {meanwhile:?} {step}: {decision:?}");
        let allowed = matches!(decision, CapabilityDecision::Allowed(_));
        let Some(changed) = changed else {
            if allowed {
                // It ended before this step, so there are no more.
                break;
            }
            assert!(expires, "{context}");
            // The token did not last until this step.
            token_ttl *= 2;
            continue;
        };
        let old = matching.unwrap_or_else(|| jit.lease());
        if allowed {
            assert_eq!(metadata(decision)["lease_id"], old.id.as_str(), "{context}");
        } else {
            let denial = denial(decision);
            let expected = match meanwhile {
                Meanwhile::TokenRevoked | Meanwhile::TokenExpires => {
                    matches!(denial, Denial::TokenLapsed)
                }
                Meanwhile::DenyThenNewLease | Meanwhile::DenyAppended => {
                    matches!(denial, Denial::Policy { .. })
                }
                Meanwhile::GrantExpires
                | Meanwhile::ServiceDisabled
                | Meanwhile::GranterDemoted
                | Meanwhile::GranterRemoved => matches!(denial, Denial::AccessWithdrawn),
            };
            assert!(expected, "{context}");
            let audited = world.last_event().await.decision;
            assert_eq!(audited, AuditDecision::Deny, "{context}");
            refused += 1;
        }
        match changed {
            Some((Some(new), _)) => assert!(world.is_unspent(&new).await, "{context}"),
            Some((None, unspent)) => {
                assert_eq!(allowed, !unspent, "{context}");
                assert_eq!(world.is_unspent(&old).await, unspent, "{context}");
            }
            // It came while the claim held the write lock, and may still come later.
            None => (world, granter) = World::granted_by_an_editor().await,
        }
        step += 1;
    }
    // Preparing, checking again and claiming take more than one step.
    assert!(refused > 1, "{credential_use:?} {path:?} {meanwhile:?}");
}

async fn on_every_path(meanwhile: Meanwhile) {
    use CredentialUse::*;
    tokio::join!(
        at_every_step(Brokered, Path::MatchingLease, meanwhile),
        at_every_step(Brokered, Path::NamedLease, meanwhile),
        at_every_step(Disclosed, Path::MatchingLease, meanwhile),
        at_every_step(Disclosed, Path::NamedLease, meanwhile),
    );
}

#[tokio::test]
async fn a_token_revoked_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::TokenRevoked).await;
}

#[tokio::test]
async fn a_token_that_expires_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::TokenExpires).await;
}

#[tokio::test]
async fn a_grant_that_expires_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::GrantExpires).await;
}

#[tokio::test]
async fn a_lease_newer_than_the_checked_rules_is_never_spent() {
    on_every_path(Meanwhile::DenyThenNewLease).await;
}

#[tokio::test]
async fn a_deny_appended_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::DenyAppended).await;
}

#[tokio::test]
async fn a_service_disabled_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::ServiceDisabled).await;
}

#[tokio::test]
async fn a_granter_demoted_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::GranterDemoted).await;
}

#[tokio::test]
async fn a_granter_removed_before_the_claim_spends_no_lease() {
    on_every_path(Meanwhile::GranterRemoved).await;
}

/// The claim of a Lease refuses this, and so does the check that has to explain it.
#[tokio::test]
async fn a_call_granted_by_a_disabled_user_does_not_run() {
    for path in [Path::ByRule, Path::MatchingLease, Path::NamedLease] {
        let mut world = World::new(&[]).await;
        let h = &world.h;
        let disabled = User {
            id: UserId::new(),
            username: "former".into(),
            disabled_at: Some(now_ms()),
            ..h.user.clone()
        };
        h.store.create_user(&disabled).await.unwrap();
        let member = VaultMember {
            vault_id: h.vault.id.clone(),
            user_id: disabled.id.clone(),
            role: VaultMemberRole::Editor,
            added_by_user_id: None,
            created_at: now_ms(),
            updated_at: now_ms(),
        };
        h.store.upsert_vault_member(&member).await.unwrap();
        world.regrant(&disabled.id).await;
        world
            .rules(&[match path {
                Path::ByRule => PolicyEffect::Allow,
                _ => PolicyEffect::Ask,
            }])
            .await;
        if path == Path::MatchingLease {
            world.lease(Some(&json!({"id": 7}))).await;
        }
        let jit = Approver::new(&world, During::Nothing);
        let decision = world.decide(&jit, json!({"id": 7})).await;
        assert!(matches!(denial(decision), Denial::AccessWithdrawn));
        assert_eq!(
            world.unused_leases().await,
            usize::from(path != Path::ByRule)
        );
    }
}

/// The Service was set to `keys_only` meanwhile. Under the mode before, `limit` was kept.
#[tokio::test]
async fn what_is_kept_follows_the_redaction_mode_at_that_time() {
    let args = json!({"limit": 50});
    let redacted = json!({"limit": "[REDACTED]"});
    let kept = async |world: &World| {
        let event = world.last_event().await;
        assert_eq!(event.event_type, EVENT);
        let meta: Value = serde_json::from_str(&event.sanitized_meta_json).unwrap();
        (event.decision, meta["arguments"].clone())
    };

    // Without a change, to be sure that there is something to redact.
    let world = World::new(&[PolicyEffect::Allow]).await;
    world.decide(&RejectAskJitHook, args.clone()).await;
    assert_eq!(kept(&world).await, (AuditDecision::Allow, args.clone()));

    // During a hold, whatever comes of it.
    let world = World::new(&[PolicyEffect::Ask]).await;
    let jit = Approver::new(&world, During::KeysOnly);
    let meta = metadata(world.decide(&jit, args.clone()).await);
    assert_eq!(meta["arguments"], redacted);
    assert_eq!(kept(&world).await, (AuditDecision::Allow, redacted.clone()));
    let pending = JitResolution::Pending(PendingApproval {
        approval_id: "ticket".into(),
        review_path: "/approve/ticket".into(),
        expires_at: 12,
        retry_hint: "later".into(),
    });
    let denied = JitResolution::Denied {
        reason: "no".into(),
        cooldown_until: None,
        approval_id: None,
    };
    for (resolution, decision) in [(pending, AuditDecision::Ask), (denied, AuditDecision::Deny)] {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let jit = Script::new(resolution, || During::KeysOnly.happen(&world));
        // A summary that stands in for the arguments is no exception.
        let summary = json!({"reason_length": 21});
        world
            .decide_showing(&jit, args.clone(), Some(&summary))
            .await;
        let expected = json!({"reason_length": "[REDACTED]"});
        assert_eq!(kept(&world).await, (decision, expected));
    }

    // During the preparation, if that fails and if the call then needs a ticket.
    for ready in [false, true] {
        let world = World::new(&[PolicyEffect::Allow]).await;
        let h = &world.h;
        let check = Check::new(ready);
        let prepare = async {
            During::KeysOnly.happen(&world).await;
            world.rules(&[PolicyEffect::Ask]).await;
            check.prepare().await
        };
        let brokered = CredentialUse::Brokered;
        let decision = world
            .decide_with(brokered, &*h.coordinator, args.clone(), None, prepare)
            .await;
        if ready {
            let CapabilityDecision::PendingApproval(ticket) = decision else {
                panic!("{decision:?}");
            };
            assert_eq!(kept(&world).await, (AuditDecision::Ask, redacted.clone()));
            let request = h.store.get_approval_request(&ticket.approval_id).await;
            let request = request.unwrap().unwrap();
            assert_eq!(request.sanitized_args_json, redacted.to_string());
            // Approvers still read the exact arguments.
            let exact = open_call(&h.channel_key, &request).unwrap().unwrap();
            assert_eq!(exact.args.value(), &args);
        } else {
            denial(decision);
            assert_eq!(kept(&world).await, (AuditDecision::Deny, redacted.clone()));
        }
    }
}

/// The Lease of a brokered call may stand in for a missing rule, but not for anything else.
#[tokio::test]
async fn a_lease_without_a_rule_does_not_outlast_the_token() {
    for revoked in [false, true] {
        let world = World::new(&[]).await;
        let lease = world.lease(Some(&json!({"id": 7}))).await;
        let check = Check::new(true);
        let prepare = async {
            if revoked {
                During::TokenRevoked.happen(&world).await;
            }
            check.prepare().await
        };
        let args = json!({"id": 7});
        let decision = world
            .decide_with(
                CredentialUse::Brokered,
                &RejectAskJitHook,
                args,
                None,
                prepare,
            )
            .await;
        if revoked {
            assert!(matches!(denial(decision), Denial::TokenLapsed));
            world.assert_unspent(&lease).await;
        } else {
            assert_eq!(metadata(decision)["lease_id"], lease.id.as_str());
        }
    }
}

/// What an ask after the preparation is subject to is the Grant as it is then.
#[tokio::test]
async fn an_ask_after_the_preparation_follows_the_updated_grant() {
    for path in [Path::ByRule, Path::MatchingLease] {
        for lowered in [false, true] {
            let world = World::new(&[match path {
                Path::ByRule => PolicyEffect::Allow,
                _ => PolicyEffect::Ask,
            }])
            .await;
            let h = &world.h;
            // One request is pending already, of the three that the Grant permits.
            let input = JitRequestInput {
                may_hold: false,
                ..h.input(CAPABILITY, json!({"id": 1}))
            };
            h.coordinator
                .request_approval(input, now_ms())
                .await
                .unwrap();
            if path == Path::MatchingLease {
                world.lease(Some(&json!({"id": 7}))).await;
            }
            let check = Check::new(true);
            let prepare = async {
                match path {
                    Path::MatchingLease => world.spend_lease().await,
                    _ => world.rules(&[PolicyEffect::Ask]).await,
                }
                if lowered {
                    let grant = Grant {
                        max_pending_approvals: 1,
                        ..h.grant.clone()
                    };
                    h.store.update_grant(&grant).await.unwrap();
                }
                check.prepare().await
            };
            let args = json!({"id": 7});
            let decision = world
                .decide_with(
                    CredentialUse::Brokered,
                    &*h.coordinator,
                    args,
                    None,
                    prepare,
                )
                .await;
            let pending = h.approvals(Some(ApprovalStatus::Pending)).await.len();
            if lowered {
                let limited = matches!(denial(decision), Denial::RateLimited { .. });
                assert!(limited, "{path:?}");
                assert_eq!(pending, 1, "{path:?}");
            } else {
                let ticket = matches!(decision, CapabilityDecision::PendingApproval(_));
                assert!(ticket, "{path:?}: {decision:?}");
                assert_eq!(pending, 2, "{path:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_lost_lease_falls_back_to_the_rule_that_allows_the_call_now() {
    for credential_use in USES {
        let world = World::new(&[PolicyEffect::Ask]).await;
        world.lease(Some(&json!({"id": 7}))).await;
        let check = Check::new(true);
        let prepare = async {
            world.rules(&[PolicyEffect::Allow]).await;
            check.prepare().await
        };
        let args = json!({"id": 7});
        let decision = world
            .decide_with(credential_use, &RejectAskJitHook, args, None, prepare)
            .await;
        let meta = metadata(decision);
        assert_eq!(meta["matched_rule_id"], world.only_rule().await.as_str());
        assert_eq!(meta["lease_id"], Value::Null);
        world.assert_allowed_once(&meta).await;
    }
}

/// With the real coordinator, which could hold the call for ten seconds and approve it inline.
#[tokio::test]
async fn the_credential_is_prepared_once_even_if_the_lease_is_lost() {
    for credential_use in USES {
        let world = World::new(&[PolicyEffect::Ask]).await;
        let h = &world.h;
        let args = json!({"id": 7});
        world.lease(Some(&args)).await;
        let check = Check::new(true);
        let prepare = async {
            world.spend_lease().await;
            check.prepare().await
        };
        let decision = world.decide_with(credential_use, &*h.coordinator, args, None, prepare);
        let decision = tokio::time::timeout(Duration::from_secs(5), decision).await;
        let decision = decision.expect("must not be held");
        assert_eq!(check.runs(), 1, "{credential_use:?}");
        let requests = h.approvals(Some(ApprovalStatus::Pending)).await;
        if credential_use == CredentialUse::Disclosed {
            assert!(matches!(denial(decision), Denial::Approval { .. }));
            assert!(requests.is_empty());
            continue;
        }
        let CapabilityDecision::PendingApproval(ticket) = decision else {
            panic!("{decision:?}");
        };
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].request.id, ticket.approval_id);
        // Approving the ticket lets the Agent retry.
        let input = h.decide(&ticket.approval_id, DecisionAction::ApproveOnce);
        h.coordinator
            .decide_approval(input, now_ms())
            .await
            .unwrap();
        let retried = world
            .decide_as(credential_use, &check, &*h.coordinator)
            .await;
        let approval = metadata(retried)["approval_id"].clone();
        assert_eq!(approval, ticket.approval_id.as_str());
        assert_eq!(check.runs(), 2, "once per call");
    }
}

#[tokio::test]
async fn an_adapter_that_approves_without_a_hold_is_not_believed() {
    let world = World::new(&[PolicyEffect::Ask]).await;
    let args = json!({"id": 7});
    world.lease(Some(&args)).await;
    let jit = Approver::new(&world, During::Nothing);
    let check = Check::new(true);
    let prepare = async {
        world.spend_lease().await;
        check.prepare().await
    };
    let decision = world
        .decide_with(CredentialUse::Brokered, &jit, args, None, prepare)
        .await;
    assert!(matches!(denial(decision), Denial::Approval { .. }));
    world.assert_unspent(&jit.lease()).await;
    assert_eq!(check.runs(), 1);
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
        let prepare = async {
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
        let event = world.last_event().await;
        assert_eq!(event.credential_id, Some(CREDENTIAL.into()));
        let meta: Value = serde_json::from_str(&event.sanitized_meta_json).unwrap();
        assert_eq!(meta["lease_id"], Value::Null);
        assert_eq!(meta["approval_id"], lease.approval_request_id.as_str());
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
        may_hold: true,
        agent_token: None,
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
    let denial = denial(decision);
    assert!(matches!(denial, Denial::RateLimited { reason } if reason == "busy"));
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
                passkey_approval: None,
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
    // The refusal names the request a human denied, and so does the one during the cooldown.
    let cooling_down = world.decide(&*h.coordinator, args.clone()).await;
    assert!(matches!(
        denial(cooling_down),
        Denial::Approval {
            cooldown_until: Some(_),
            ..
        }
    ));
    let mut events = world.events().await;
    events.retain(|(event_type, ..)| event_type == EVENT);
    for (_, audited, meta) in &events[1..] {
        assert_eq!(*audited, AuditDecision::Deny);
        assert_eq!(meta["approval_id"], second.id.as_str());
        assert_eq!(meta["lease_id"], Value::Null);
    }
    assert_eq!(events.len(), 3);
}
