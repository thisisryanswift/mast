//! One capability decision for both kinds of caller: every scenario here runs once as an MCP
//! tool call and once as a break-glass checkout, over real HTTP, and must be decided alike.
//! Only the wire format of the answer differs.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::Harness;
use futures::future::join_all;
use mast_core::*;
use mast_jit::{DecideInput, DecisionAction, DecisionVia, open_call};
use mast_store::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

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

    /// Replaces the Policy Rules, which also revokes every Lease.
    async fn rules(&self, effects: &[PolicyEffect]) {
        let rules: Vec<_> = effects
            .iter()
            .map(|effect| PolicyRule {
                id: PolicyRuleId::new(),
                grant_id: self.grant.clone(),
                capability: self.capability().into(),
                effect: *effect,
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

    fn call(&self, reason: &str) -> tokio::task::JoinHandle<Answer> {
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
                        assert_eq!(body["password"], LOGIN_PASSWORD);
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

    async fn wait_for_request(&self) -> ApprovalRequest {
        for _ in 0..200 {
            if let Some(approval) = self.approvals().await.pop() {
                return approval;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("no Approval Request");
    }

    async fn decide(&self, approval: &ApprovalRequestId, decision: DecisionAction) {
        let input = DecideInput {
            approval_id: approval.clone(),
            approver_user_id: self.owner.clone(),
            decision,
            via: DecisionVia::Session,
            vault_master_password: None,
        };
        let decided = self.h.state.jit.decide_approval(input, now_ms()).await;
        decided.unwrap();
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
            status: ApprovalStatus::Approved,
            decision_scope: Some(DecisionScope::Once),
            decided_by_user_id: Some(self.owner.clone()),
            decided_at: Some(now_ms()),
            consumed_at: None,
            expires_at: now_ms() + 60_000,
            created_at: now_ms(),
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
            let denied = match caller {
                Caller::Mcp => Answer::Refused(StatusCode::OK, "policy_denied".into()),
                Caller::Checkout => Answer::Refused(StatusCode::FORBIDDEN, "forbidden".into()),
            };
            assert_eq!(world.call("incident").await.unwrap(), denied, "{caller:?}");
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
        // The loser asks for an approval of its own.
        let request = world.wait_for_request().await;
        world.decide(&request.id, DecisionAction::Deny).await;
        let answers = [a.await.unwrap(), b.await.unwrap()];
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
        let request = world.wait_for_request().await;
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
        world.decide(&request.id, DecisionAction::ApproveOnce).await;
        assert_eq!(held.await.unwrap(), Answer::Executed, "{caller:?}");
        let stored = world.approval(&request.id).await;
        assert_eq!(stored.status, ApprovalStatus::Consumed, "{caller:?}");

        // Used up, and never good for other arguments.
        for reason in ["incident 42", "incident 43"] {
            let again = world.call(reason);
            let next = loop {
                let last = world.approvals().await.pop().unwrap();
                if last.status == ApprovalStatus::Pending {
                    break last;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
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
    ];
    let cases = CALLERS
        .iter()
        .flat_map(|caller| changes.map(|(change, status)| refuses_after(*caller, change, status)));
    join_all(cases).await;
}

/// `checkout` is the status a checkout is refused with. An MCP refusal is a tool result.
async fn refuses_after(caller: Caller, change: Change, checkout: StatusCode) {
    use Change::*;
    let world = World::new(caller).await;
    world.rules(&[PolicyEffect::Ask]).await;
    let held = world.call("incident");
    let request = world.wait_for_request().await;
    let store = world.store();
    match change {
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
    world.decide(&request.id, DecisionAction::ApproveOnce).await;
    let answer = held.await.unwrap();
    let context = format!("{caller:?} {change:?}: {answer:?}");
    assert_eq!(world.executions(), 0, "{context}");
    match (caller, &answer) {
        (Caller::Mcp, Answer::Refused(_, got)) => {
            assert_eq!(got, "policy_denied", "{context}");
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
}
