//! One capability decision for both kinds of caller: every scenario here runs once as an MCP
//! tool call and once as a break-glass checkout, over real HTTP, and must be decided alike.
//! Only the wire format of the answer differs.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::Harness;
use futures::future::join_all;
use mast_core::*;
use mast_jit::{DecideInput, DecideOutput, DecisionAction, DecisionVia, open_call};
use mast_store::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

const LOGIN_PASSWORD: &str = "break-glass-pa55word-value";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Caller {
    Mcp,
    Checkout,
}

const CALLERS: [Caller; 2] = [Caller::Mcp, Caller::Checkout];

/// What the Agent learned, whatever the wire format.
#[derive(Debug, PartialEq)]
enum Answer {
    Executed,
    Pending(String),
    Refused(StatusCode, String),
}

/// A Service with one capability, and an Agent with a Grant on it.
struct World {
    h: Harness,
    caller: Caller,
    owner: UserId,
    vault: VaultId,
    service: ServiceId,
    agent: AgentId,
    grant: GrantId,
    token: String,
    executed: Arc<AtomicUsize>,
}

impl World {
    async fn new(caller: Caller) -> Self {
        let executed = Arc::new(AtomicUsize::new(0));
        let mut h = Harness::start().await;
        let (owner, vault) = h.setup_admin().await;
        let service = match caller {
            Caller::Mcp => json!({
                "slug": "target", "display_name": "Target", "service_kind": "mcp_remote",
                "upstream_url": upstream(executed.clone()).await,
                "mcp_transport": "streamable_http", "auth_mode": "none",
            }),
            Caller::Checkout => json!({
                "slug": "target", "display_name": "Target", "service_kind": "generic_secret",
                "auth_mode": "http_basic",
                "generic_login": {"username": "dbadmin", "password": LOGIN_PASSWORD,
                                  "custom_fields": {"region": "eu"},
                                  "allow_break_glass_checkout": true},
            }),
        };
        let mut post = async |path: String, body: Value| {
            let reply = h.req(Method::POST, &path, Some(body)).await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
            reply.body
        };
        let id = |value: &Value| value["id"].as_str().unwrap().to_owned();
        let service = id(&post(format!("/vaults/{vault}/services"), service).await["service"]);
        let agent = json!({"slug": "bot", "display_name": "Bot"});
        let agent = id(&post("/agents".into(), agent).await["agent"]);
        let token = post(format!("/agents/{agent}/tokens"), json!({"label": "t"})).await;
        let grant = json!({"agent_id": agent, "service_id": service, "rules": []});
        let grant = id(&post("/grants".into(), grant).await["grant"]);
        Self {
            h,
            caller,
            owner,
            vault: vault.into(),
            service: service.into(),
            agent: agent.into(),
            grant: grant.into(),
            token: token["plaintext_token"].as_str().unwrap().to_owned(),
            executed,
        }
    }

    fn store(&self) -> &SqliteStore {
        &self.h.state.store
    }

    fn capability(&self) -> &'static str {
        match self.caller {
            Caller::Mcp => "review",
            Caller::Checkout => "secret:checkout",
        }
    }

    fn args(&self, reason: &str) -> Value {
        json!({ "reason": reason })
    }

    /// Someone else owns the Vault from now on and decides on requests. The User who granted
    /// the Agent access is no member anymore.
    async fn replace_owner(&mut self) {
        let former = self.add_owner().await;
        let removed = self.store().remove_vault_member(&self.vault, &former).await;
        assert!(removed.unwrap());
    }

    /// Someone else owns the Vault, too, and decides on requests from now on. Returns the User
    /// who did until now, and who owns the Agent.
    async fn add_owner(&mut self) -> UserId {
        let store = self.store();
        let former = store.get_user_by_id(&self.owner).await.unwrap().unwrap();
        let next = User {
            id: UserId::new(),
            username: "next".into(),
            email: None,
            ..former
        };
        store.create_user(&next).await.unwrap();
        let member = VaultMember {
            vault_id: self.vault.clone(),
            user_id: next.id.clone(),
            role: VaultMemberRole::Owner,
            added_by_user_id: Some(self.owner.clone()),
            created_at: now_ms(),
            updated_at: now_ms(),
        };
        store.upsert_vault_member(&member).await.unwrap();
        std::mem::replace(&mut self.owner, next.id)
    }

    /// Replaces the Policy Rules, which also revokes every Lease.
    async fn rules(&self, effects: &[PolicyEffect]) {
        let rules: Vec<_> = effects
            .iter()
            .map(|effect| PolicyRule {
                id: PolicyRuleId::new(),
                grant_id: self.grant.clone(),
                capability: self.capability().into(),
                effect: *effect,
                approval_mode: ApprovalMode::Any,
                constraints_json: "{}".into(),
                priority: 0,
                created_at: now_ms(),
                updated_at: now_ms(),
            })
            .collect();
        self.store()
            .replace_policy_rules(&self.grant, &rules)
            .await
            .unwrap();
    }

    fn call(&self, reason: &str) -> JoinHandle<Answer> {
        let (path, body) = match self.caller {
            Caller::Mcp => (
                "/mcp/personal/target".to_owned(),
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": self.capability(), "arguments": self.args(reason)}}),
            ),
            Caller::Checkout => (
                format!("/api/v1/services/{}/secret/checkout", self.service),
                self.args(reason),
            ),
        };
        let request = self
            .h
            .client
            .post(format!("{}{path}", self.h.base))
            .header("Accept", "application/json, text/event-stream")
            .bearer_auth(&self.token)
            .json(&body)
            .send();
        let (caller, executed) = (self.caller, self.executed.clone());
        tokio::spawn(async move {
            let reply = request.await.unwrap();
            let status = reply.status();
            let body: Value = reply.json().await.unwrap();
            let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
            match caller {
                Caller::Mcp => {
                    let refusal = &body["result"]["structuredContent"];
                    match refusal["mast_error"].as_str() {
                        Some("pending_approval") => Answer::Pending(text(&refusal["approval_id"])),
                        Some(code) => Answer::Refused(status, code.to_owned()),
                        None if status.is_success() => Answer::Executed,
                        None => Answer::Refused(status, text(&body["error"]["code"])),
                    }
                }
                Caller::Checkout => match status {
                    StatusCode::OK => {
                        let login = json!({"username": "dbadmin", "password": LOGIN_PASSWORD,
                                           "url": null, "custom_fields": {"region": "eu"}});
                        assert_eq!(body, login);
                        executed.fetch_add(1, Ordering::SeqCst);
                        Answer::Executed
                    }
                    StatusCode::ACCEPTED => {
                        assert_eq!(body["status"], "pending_approval");
                        Answer::Pending(text(&body["approval_id"]))
                    }
                    _ => {
                        assert!(!body.to_string().contains(LOGIN_PASSWORD));
                        Answer::Refused(status, text(&body["error"]["code"]))
                    }
                },
            }
        })
    }

    fn executions(&self) -> usize {
        self.executed.load(Ordering::SeqCst)
    }

    async fn approvals(&self) -> Vec<ApprovalRequest> {
        let mut found = Vec::new();
        for event in self.store().list_all_audit_events_ordered().await.unwrap() {
            if event.event_type == "approval.requested" {
                let meta: Value = serde_json::from_str(&event.sanitized_meta_json).unwrap();
                let id = ApprovalRequestId::from(meta["approval_id"].as_str().unwrap());
                found.push(self.approval(&id).await);
            }
        }
        found
    }

    async fn approval(&self, id: &ApprovalRequestId) -> ApprovalRequest {
        let found = self.store().get_approval_request(id).await.unwrap();
        found.unwrap()
    }

    /// The Approval Request that one of `calls` is held for. Fails once they all returned.
    async fn wait_for_request(&self, calls: &[&JoinHandle<Answer>]) -> ApprovalRequest {
        for _ in 0..250 {
            let last = self.approvals().await.pop();
            if let Some(last) = last.filter(|last| last.status == ApprovalStatus::Pending) {
                return last;
            }
            let returned = calls.iter().all(|call| call.is_finished());
            assert!(!returned, "{:?} asked nobody", self.caller);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{:?}: no Approval Request", self.caller);
    }

    /// How a call is refused by the Policy Rules.
    fn denied(&self) -> Answer {
        match self.caller {
            Caller::Mcp => Answer::Refused(StatusCode::OK, "policy_denied".into()),
            Caller::Checkout => Answer::Refused(StatusCode::FORBIDDEN, "forbidden".into()),
        }
    }

    async fn try_decide(
        &self,
        approval: &ApprovalRequestId,
        decision: DecisionAction,
    ) -> MastResult<DecideOutput> {
        let input = DecideInput {
            approval_id: approval.clone(),
            approver_user_id: self.owner.clone(),
            decision,
            via: DecisionVia::Session,
            vault_master_password: None,
            passkey_approval: None,
        };
        self.h.state.jit.decide_approval(input, now_ms()).await
    }

    async fn decide(
        &self,
        approval: &ApprovalRequestId,
        decision: DecisionAction,
    ) -> Option<LeaseId> {
        self.try_decide(approval, decision).await.unwrap().lease_id
    }

    /// A Lease as an approval leaves it behind, without anyone waiting for it.
    async fn lease(&self, exact_reason: Option<&str>) -> EphemeralLease {
        let call_hash = compute_call_hash(
            self.agent.as_str(),
            self.service.as_str(),
            self.capability(),
            &self.args(exact_reason.unwrap_or("any")),
        );
        let url = self.stored_service().await.upstream_url;
        let approval = ApprovalRequest {
            id: ApprovalRequestId::new(),
            grant_id: self.grant.clone(),
            agent_id: self.agent.clone(),
            service_id: self.service.clone(),
            approver_user_id: self.owner.clone(),
            capability: self.capability().into(),
            call_hash: call_hash.clone(),
            sanitized_args_json: "{}".into(),
            full_args_enc: None,
            approval_mode: ApprovalMode::Any,
            approval_proof_enc: None,
            status: ApprovalStatus::Approved,
            decision_scope: Some(match exact_reason {
                Some(_) => DecisionScope::Once,
                None => DecisionScope::Lease,
            }),
            decided_by_user_id: Some(self.owner.clone()),
            decided_at: Some(now_ms()),
            consumed_at: None,
            expires_at: now_ms() + 60_000,
            created_at: now_ms(),
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
        };
        let store = self.store();
        store
            .create_approval_request(&approval, url.as_deref())
            .await
            .unwrap();
        let lease = EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: approval.id,
            grant_id: self.grant.clone(),
            capability: self.capability().into(),
            call_hash: exact_reason.map(|_| call_hash),
            remaining_uses: exact_reason.map(|_| 1),
            expires_at: now_ms() + 60_000,
            revoked_at: None,
            created_at: now_ms(),
        };
        store.create_lease(&lease, url.as_deref()).await.unwrap();
        lease
    }

    async fn active_leases(&self) -> Vec<EphemeralLease> {
        self.store()
            .list_active_leases(&self.grant, self.capability(), now_ms())
            .await
            .unwrap()
    }

    async fn stored_service(&self) -> Service {
        let found = self.store().get_service_by_id(&self.service).await;
        found.unwrap().unwrap()
    }

    /// Of the calls themselves, not of their Approval Requests.
    async fn call_events(&self) -> Vec<(AuditDecision, Value)> {
        let events = self.store().list_all_audit_events_ordered().await.unwrap();
        assert!(mast_crypto::verify_audit_chain(&events).valid);
        assert!(!format!("{events:?}").contains(LOGIN_PASSWORD));
        let of_calls = |event: &AuditEvent| {
            matches!(
                event.event_type.as_str(),
                "mcp.tool_call" | "secret.break_glass_checkout"
            )
        };
        events
            .into_iter()
            .filter(of_calls)
            .map(|event| {
                let meta = serde_json::from_str(&event.sanitized_meta_json).unwrap();
                (event.decision, meta)
            })
            .collect()
    }
}

async fn upstream(executed: Arc<AtomicUsize>) -> String {
    let handler = move |axum::Json(rpc): axum::Json<Value>| {
        let executed = executed.clone();
        async move {
            assert_eq!(rpc["method"], "tools/call");
            executed.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"jsonrpc": "2.0", "id": rpc["id"], "result": {"done": true}}))
        }
    };
    let app = axum::Router::new().route("/mcp", axum::routing::post(handler));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn an_explicit_deny_beats_a_lease_and_leaves_it_unused() {
    join_all(CALLERS.map(async |caller| {
        let world = World::new(caller).await;
        world.rules(&[PolicyEffect::Ask, PolicyEffect::Deny]).await;
        for exact in [Some("incident"), None] {
            let lease = world.lease(exact).await;
            assert_eq!(
                world.call("incident").await.unwrap(),
                world.denied(),
                "{caller:?}"
            );
            let left = world.active_leases().await;
            assert!(left.iter().any(|left| left.id == lease.id), "{caller:?}");
            let approval = world.approval(&lease.approval_request_id).await;
            assert_eq!(approval.status, ApprovalStatus::Approved, "{caller:?}");
        }
        assert_eq!(world.executions(), 0);
        assert!(world.approvals().await.is_empty(), "nobody may be asked");
        let events = world.call_events().await;
        assert!(events.iter().all(|(d, _)| *d == AuditDecision::Deny));
        assert_eq!(events.len(), 2, "{caller:?}");
    }))
    .await;
}

#[tokio::test]
async fn an_allowed_call_runs_without_asking_anyone() {
    join_all(CALLERS.map(async |caller| {
        let world = World::new(caller).await;
        world.rules(&[PolicyEffect::Ask, PolicyEffect::Allow]).await;
        assert_eq!(world.call("routine").await.unwrap(), Answer::Executed);
        assert_eq!(world.executions(), 1, "{caller:?}");
        assert!(world.approvals().await.is_empty(), "{caller:?}");
        let events = world.call_events().await;
        assert_eq!(events.len(), 1, "{caller:?}");
        assert_eq!(events[0].0, AuditDecision::Allow, "{caller:?}");
    }))
    .await;
}

#[tokio::test]
async fn a_single_use_lease_runs_exactly_one_of_two_racing_calls() {
    join_all(CALLERS.map(async |caller| {
        let world = World::new(caller).await;
        world.rules(&[PolicyEffect::Ask]).await;
        let lease = world.lease(Some("incident")).await;
        let (a, b) = (world.call("incident"), world.call("incident"));
        // The loser asks for an approval of its own. If it already saw the Lease, a checkout is
        // refused instead, and an MCP call is not held. That depends on how close the race was.
        while !(a.is_finished() && b.is_finished()) {
            let last = world.approvals().await.pop();
            if let Some(last) = last.filter(|last| last.status == ApprovalStatus::Pending) {
                world.decide(&last.id, DecisionAction::Deny).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(caller == Caller::Checkout || world.approvals().await.len() == 1);
        let answers = [a.await.unwrap(), b.await.unwrap()];
        let lost = |answer: &Answer| match answer {
            Answer::Pending(_) => caller == Caller::Mcp,
            answer => *answer == world.denied(),
        };
        assert!(answers.iter().any(lost), "{answers:?}");
        let executed = answers.iter().filter(|a| **a == Answer::Executed).count();
        assert_eq!((executed, world.executions()), (1, 1), "{answers:?}");
        let approval = world.approval(&lease.approval_request_id).await;
        assert_eq!(approval.status, ApprovalStatus::Consumed, "{caller:?}");
        let events = world.call_events().await;
        let (_, allowed) = events
            .iter()
            .find(|(decision, _)| *decision == AuditDecision::Allow)
            .unwrap();
        assert_eq!(allowed["lease_id"], lease.id.as_str(), "{caller:?}");
        assert_eq!(allowed["approval_id"], approval.id.as_str(), "{caller:?}");
    }))
    .await;
}

#[tokio::test]
async fn an_approval_covers_exactly_the_call_that_was_held() {
    join_all(CALLERS.map(async |caller| {
        let world = World::new(caller).await;
        world.rules(&[PolicyEffect::Ask]).await;
        let held = world.call("incident 42");
        let request = world.wait_for_request(&[&held]).await;
        let args = world.args("incident 42");
        let (agent, service) = (world.agent.as_str(), world.service.as_str());
        let expected = compute_call_hash(agent, service, world.capability(), &args);
        assert_eq!(request.call_hash, expected, "{caller:?}");
        // The approver decides on the exact arguments; no summary or Audit Event has them.
        let exact = open_call(&world.h.state.host_key, &request);
        let exact = exact.unwrap().unwrap();
        assert_eq!(exact.args.value(), &args, "{caller:?}");
        assert_eq!(exact.capability, world.capability(), "{caller:?}");
        if caller == Caller::Checkout {
            assert_eq!(request.sanitized_args_json, r#"{"reason_length":11}"#);
        }
        let lease = world.decide(&request.id, DecisionAction::ApproveOnce).await;
        assert_eq!(held.await.unwrap(), Answer::Executed, "{caller:?}");
        let (decision, meta) = world.call_events().await.pop().unwrap();
        assert_eq!(decision, AuditDecision::Allow, "{caller:?}");
        assert_eq!(meta["approval_id"], request.id.as_str(), "{caller:?}");
        assert_eq!(meta["lease_id"], lease.unwrap().as_str(), "{caller:?}");
        let stored = world.approval(&request.id).await;
        assert_eq!(stored.status, ApprovalStatus::Consumed, "{caller:?}");

        // Used up, and never good for other arguments.
        for reason in ["incident 42", "incident 43"] {
            let again = world.call(reason);
            let next = world.wait_for_request(&[&again]).await;
            world.decide(&next.id, DecisionAction::Deny).await;
            assert!(matches!(again.await.unwrap(), Answer::Refused(..)));
        }
        assert_eq!(world.executions(), 1, "{caller:?}");
        let events = world.store().list_all_audit_events_ordered().await.unwrap();
        if caller == Caller::Checkout {
            assert!(!format!("{events:?}").contains("incident 42"));
        }
    }))
    .await;
}

/// What a User changes while the call waits, before someone approves it anyway.
#[derive(Clone, Copy, Debug)]
enum Change {
    ExplicitDeny,
    RuleRemoved,
    TokenRevoked,
    ServiceDisabled,
    ServiceReconfigured,
    GranterRemoved,
    /// The User who owns the Agent. Without what else disabling them does, which would end the
    /// request.
    AgentOwnerDisabled,
}

#[tokio::test]
async fn whatever_was_withdrawn_during_the_hold_refuses_the_approved_call() {
    use Change::*;
    let changes = [
        (ExplicitDeny, StatusCode::FORBIDDEN),
        (RuleRemoved, StatusCode::FORBIDDEN),
        (TokenRevoked, StatusCode::UNAUTHORIZED),
        (ServiceDisabled, StatusCode::FORBIDDEN),
        (ServiceReconfigured, StatusCode::CONFLICT),
        (GranterRemoved, StatusCode::FORBIDDEN),
        (AgentOwnerDisabled, StatusCode::UNAUTHORIZED),
    ];
    let cases = CALLERS
        .iter()
        .flat_map(|caller| changes.map(|(change, status)| refuses_after(*caller, change, status)));
    join_all(cases).await;
}

/// `checkout` is the status a checkout is refused with. An MCP refusal is a tool result, unless
/// it is about the token or the Grant.
async fn refuses_after(caller: Caller, change: Change, checkout: StatusCode) {
    use Change::*;
    let mut world = World::new(caller).await;
    world.rules(&[PolicyEffect::Ask]).await;
    let held = world.call("incident");
    let request = world.wait_for_request(&[&held]).await;
    if matches!(change, GranterRemoved) {
        world.replace_owner().await;
    }
    if matches!(change, AgentOwnerDisabled) {
        let owner = world.add_owner().await;
        let disabled = world.store().hold_user_change(&owner, UserChange::Disabled);
        disabled.await.unwrap().commit().await.unwrap();
    }
    let store = world.store();
    match change {
        GranterRemoved | AgentOwnerDisabled => {}
        ExplicitDeny => world.rules(&[PolicyEffect::Ask, PolicyEffect::Deny]).await,
        RuleRemoved => world.rules(&[]).await,
        TokenRevoked => {
            let tokens = store.list_tokens_for_agent(&world.agent).await.unwrap();
            let revoked = store.revoke_agent_token(&tokens[0].id, now_ms()).await;
            assert!(revoked.unwrap());
        }
        ServiceDisabled => {
            let mut service = world.stored_service().await;
            service.enabled = false;
            store.update_service(&service).await.unwrap();
        }
        ServiceReconfigured => {
            let mut service = world.stored_service().await;
            let mut config: Value = serde_json::from_str(&service.config_json).unwrap();
            config["allow_cidrs"] = json!(["192.0.2.0/24"]);
            service.config_json = config.to_string();
            store.update_service(&service).await.unwrap();
        }
    }
    if matches!(
        change,
        ServiceDisabled | GranterRemoved | AgentOwnerDisabled
    ) {
        // Grant authority withdrawals (`grant_authorizes`) fail closed at approval decision time
        // so no Lease is ever minted for a disabled Service, removed granter, or disabled Agent owner.
        let pre_lease = {
            // Also verify a pre-existing Lease minted before withdrawal cannot execute afterwards:
            // here `change` already ran, so first verify approving `request` is refused with zero Leases.
            let refused = world
                .try_decide(&request.id, DecisionAction::ApproveOnce)
                .await;
            assert!(
                matches!(
                    refused,
                    Err(MastError::ServiceDisabled(_) | MastError::Forbidden(_))
                ),
                "{caller:?} {change:?}: {refused:?}"
            );
            assert!(
                world.active_leases().await.is_empty(),
                "{caller:?} {change:?}: no Lease may be created"
            );
            assert_eq!(
                world.approval(&request.id).await.status,
                ApprovalStatus::Pending,
                "{caller:?} {change:?}"
            );
            world.decide(&request.id, DecisionAction::Deny).await;
            let held_answer = held.await.unwrap();
            assert!(
                matches!(held_answer, Answer::Refused(..)),
                "{caller:?} {change:?}: {held_answer:?}"
            );
            assert_eq!(world.executions(), 0, "{caller:?} {change:?}");
            world.lease(Some("pre-existing")).await
        };

        let retry = world.call("pre-existing").await.unwrap();
        let context = format!("{caller:?} {change:?}: {retry:?}");
        assert_eq!(world.executions(), 0, "{context}");
        match (caller, &retry) {
            (Caller::Mcp, Answer::Refused(status, got)) => {
                let expected = match change {
                    AgentOwnerDisabled => (StatusCode::UNAUTHORIZED, "unauthorized"),
                    ServiceDisabled => (StatusCode::FORBIDDEN, "service_disabled"),
                    GranterRemoved => (StatusCode::FORBIDDEN, "forbidden"),
                    _ => unreachable!(),
                };
                assert_eq!((*status, got.as_str()), expected, "{context}");
            }
            (Caller::Checkout, Answer::Refused(got, _)) => {
                let expected_status = match change {
                    GranterRemoved => StatusCode::NOT_FOUND,
                    _ => checkout,
                };
                assert_eq!(*got, expected_status, "{context}");
            }
            _ => panic!("{context}"),
        }
        let left = world.active_leases().await;
        assert_eq!(left.len(), 1, "{context}");
        assert_eq!(left[0].id, pre_lease.id, "{context}");
        assert_eq!(left[0].remaining_uses, Some(1), "{context}");
        return;
    }

    let lease = world.decide(&request.id, DecisionAction::ApproveOnce).await;
    let answer = held.await.unwrap();
    let context = format!("{caller:?} {change:?}: {answer:?}");
    assert_eq!(world.executions(), 0, "{context}");
    match (caller, &answer) {
        (Caller::Mcp, Answer::Refused(status, got)) => {
            let expected = match change {
                TokenRevoked | AgentOwnerDisabled => (StatusCode::UNAUTHORIZED, "unauthorized"),
                ServiceDisabled | GranterRemoved => (StatusCode::FORBIDDEN, "forbidden"),
                _ => (StatusCode::OK, "policy_denied"),
            };
            assert_eq!((*status, got.as_str()), expected, "{context}");
        }
        (Caller::Checkout, Answer::Refused(got, _)) => {
            assert_eq!(*got, checkout, "{context}");
        }
        _ => panic!("{context}"),
    }
    // The refusal is on record, with the approval it overrode.
    let events = store.list_all_audit_events_ordered().await.unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.decision, AuditDecision::Deny, "{context}");
    assert_eq!(last.service_id.as_ref(), Some(&world.service), "{context}");
    assert_eq!(last.vault_id.as_ref(), Some(&world.vault), "{context}");
    assert!(
        last.sanitized_meta_json.contains(request.id.as_str()),
        "{context}: {last:?}"
    );
    // The refused call has not used up its approval.
    let left = world.active_leases().await;
    assert_eq!(left.len(), 1, "{context}");
    assert_eq!(Some(&left[0].id), lease.as_ref(), "{context}");
    assert_eq!(left[0].remaining_uses, Some(1), "{context}");
    let approval = world.approval(&request.id).await;
    assert_eq!(approval.status, ApprovalStatus::Approved, "{context}");

    // So an identical retry is decided by the policy as it is now, see
    // `a_lease_without_a_policy_rule_is_good_for_brokered_calls_only`.
    if matches!(change, ExplicitDeny | RuleRemoved) {
        let runs = matches!((change, caller), (RuleRemoved, Caller::Mcp));
        let expected = if runs {
            Answer::Executed
        } else {
            world.denied()
        };
        assert_eq!(world.call("incident").await.unwrap(), expected, "{context}");
        let left = world.active_leases().await.len();
        assert_eq!(left, usize::from(!runs), "{context}");
    }
}

/// Architecture §4.3 lets a Lease stand in for a missing Policy Rule. That is for calls MAST
/// runs itself, never for handing out a Credential.
#[tokio::test]
async fn a_lease_without_a_policy_rule_is_good_for_brokered_calls_only() {
    join_all(CALLERS.map(async |caller| {
        let world = World::new(caller).await;
        for exact in [Some("incident"), None] {
            world.rules(&[]).await;
            let lease = world.lease(exact).await;
            let answer = world.call("incident").await.unwrap();
            let left = world.active_leases().await;
            match caller {
                Caller::Mcp => {
                    assert_eq!(answer, Answer::Executed);
                    assert_eq!(left.len(), usize::from(exact.is_none()));
                }
                Caller::Checkout => {
                    assert_eq!(answer, world.denied());
                    assert_eq!(left.len(), 1);
                    assert_eq!(left[0].remaining_uses, lease.remaining_uses);
                }
            }
        }
        assert!(world.approvals().await.is_empty(), "{caller:?}");
    }))
    .await;
}

/// Whoever may check out already was approved, so nobody is asked again. An MCP call still
/// asks, which lets the approver unlock the Vault in the same step.
#[tokio::test]
async fn a_locked_vault_keeps_the_lease() {
    join_all(CALLERS.map(async |caller| {
        for exact in [Some("incident"), None] {
            let world = World::new(caller).await;
            world.rules(&[PolicyEffect::Ask]).await;
            let lease = world.lease(exact).await;
            assert!(world.h.state.keyring.lock(&world.vault));
            let call = world.call("incident");
            match caller {
                Caller::Mcp => {
                    world.wait_for_request(&[&call]).await;
                    call.abort();
                }
                Caller::Checkout => {
                    let locked = Answer::Refused(StatusCode::LOCKED, "vault_locked".into());
                    assert_eq!(call.await.unwrap(), locked);
                    assert!(world.approvals().await.is_empty());
                }
            }
            let left = world.active_leases().await;
            assert_eq!(left.len(), 1, "{caller:?}");
            assert_eq!(left[0].id, lease.id, "{caller:?}");
            assert_eq!(left[0].remaining_uses, lease.remaining_uses, "{caller:?}");
            assert_eq!(world.executions(), 0, "{caller:?}");
        }
    }))
    .await;
}

#[tokio::test]
async fn a_checkout_without_a_credential_can_be_retried_on_the_same_lease() {
    let world = World::new(Caller::Checkout).await;
    world.rules(&[PolicyEffect::Ask]).await;
    let lease = world.lease(Some("incident")).await;
    let store = world.store();
    let service = world.stored_service().await;
    let kind = CredentialKind::GenericLogin;
    let login = store.get_credential_for_service(&service, kind).await;
    let login = login.unwrap().unwrap();
    let deleted = store.delete_credentials_for_service(&world.service).await;
    assert_eq!(deleted.unwrap(), 1);
    let missing = Answer::Refused(StatusCode::NOT_FOUND, "not_found".into());
    assert_eq!(world.call("incident").await.unwrap(), missing);
    assert_eq!(world.active_leases().await[0].remaining_uses, Some(1));

    let url = service.upstream_url.as_deref();
    store.upsert_credential(&login, url).await.unwrap();
    assert_eq!(world.call("incident").await.unwrap(), Answer::Executed);
    let (_, meta) = world.call_events().await.pop().unwrap();
    assert_eq!(meta["lease_id"], lease.id.as_str());
    let events = store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.last().unwrap().credential_id, Some(login.id));
    assert!(world.active_leases().await.is_empty());
    assert!(world.approvals().await.is_empty());
}
