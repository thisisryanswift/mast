//! Editing a Grant's policy through the live router: atomic conditional saves and rule
//! validation.

use std::sync::Arc;

use mast_core::*;
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::{AuditRepo, GrantRepo, ServiceRepo, SqliteStore};
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";

struct Harness {
    base: String,
    client: reqwest::Client,
    cookie: Option<String>,
    state: AppState,
}

type Reply = (StatusCode, Value);

impl Harness {
    /// A server whose admin is logged in. Returns the admin's default Vault ID.
    async fn start() -> (Self, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let state =
            AppState::new(store, Key256::generate(), ServerConfig::new(base.clone())).unwrap();
        tokio::spawn(mast_server::serve(listener, state.clone()));
        let mut h = Self {
            base,
            client: reqwest::Client::new(),
            cookie: None,
            state,
        };
        let (status, body) = h
            .post(
                "/auth/setup",
                json!({"username": "alice", "display_name": "Alice", "password": PASSWORD}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let vault = id_of(&body["default_vault"]);
        (h, vault)
    }

    async fn send(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut request = self
            .client
            .request(method, format!("{}/api/v1{path}", self.base))
            .header("X-MAST-CSRF", "1");
        if let Some(cookie) = &self.cookie {
            request = request.header(COOKIE, cookie);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        if let Some(cookie) = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("mast_session="))
        {
            self.cookie = Some(cookie.split(';').next().unwrap().to_owned());
        }
        let status = response.status();
        let text = response.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, None).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body)).await
    }

    async fn put_rules(&mut self, grant: &Value, body: Value) -> Reply {
        let path = format!("/grants/{}/rules", id_of(grant));
        self.send(Method::PUT, &path, Some(body)).await
    }

    async fn agent(&mut self, slug: &str) -> String {
        let (status, body) = self
            .post("/agents", json!({"slug": slug, "display_name": slug}))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        id_of(&body["agent"])
    }

    /// An `mcp_remote` Service whose cached catalog is `tools` (never contacted).
    async fn mcp_service(&mut self, vault: &str, slug: &str, tools: Value) -> String {
        let (status, body) = self
            .post(
                &format!("/vaults/{vault}/services"),
                json!({
                    "slug": slug, "display_name": slug, "service_kind": "mcp_remote",
                    "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
                    "audit_redaction_mode": "keys_only"
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let id = id_of(&body["service"]);
        self.set_catalog(&id, tools).await;
        id
    }

    async fn set_catalog(&self, service: &str, tools: Value) {
        self.state
            .store
            .update_service_discovered_tools(&service.into(), Some(&tools.to_string()), 42)
            .await
            .unwrap();
    }

    async fn grant(&mut self, agent: &str, service: &str, rules: Value) -> Value {
        let (status, body) = self
            .post(
                "/grants",
                json!({"agent_id": agent, "service_id": service, "rules": rules}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["grant"].clone()
    }

    async fn listed_grant(&mut self, id: &str) -> Value {
        let (_, body) = self.get("/grants").await;
        body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id)
            .unwrap_or_else(|| panic!("no Grant {id}: {body}"))
            .clone()
    }

    async fn audit_meta(&self, event_type: &str) -> Vec<Value> {
        self.state
            .store
            .list_all_audit_events_ordered()
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == event_type)
            .map(|e| serde_json::from_str(&e.sanitized_meta_json).unwrap())
            .collect()
    }
}

fn id_of(value: &Value) -> String {
    value["id"].as_str().unwrap().to_owned()
}

fn rule_ids(grant: &Value) -> Vec<Value> {
    grant["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].clone())
        .collect()
}

fn message(body: &Value) -> &str {
    body["error"]["message"].as_str().unwrap()
}

#[tokio::test]
async fn saving_rules_is_atomic_and_refuses_a_stale_draft() {
    let (mut h, vault) = Harness::start().await;
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "*"}, {"name": "send"}]))
        .await;
    let agent = h.agent("bot").await;

    // The DTO carries the pattern matching only the tool literally named `*`.
    let (_, body) = h.get(&format!("/services/{service}")).await;
    assert_eq!(body["service"]["discovered_tools"][0]["name"], "*");
    assert_eq!(body["service"]["discovered_tools"][0]["capability"], "\\*");

    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "send", "effect": "ask", "priority": 0}]),
        )
        .await;
    assert_eq!(grant["rules"][0]["priority"], 0);
    let created = h.audit_meta("grant.created").await;
    assert_eq!(
        created[0]["rules"],
        json!([{"capability": "send", "effect": "ask"}])
    );

    // "Promote to Allow" while a long review is open.
    h.state
        .store
        .append_policy_rule(&PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: id_of(&grant).as_str().into(),
            capability: "send".into(),
            effect: PolicyEffect::Allow,
            constraints_json: "{}".into(),
            priority: 0,
            created_at: 0,
            updated_at: 0,
        })
        .await
        .unwrap();
    let draft = json!({
        "unknown_tool_action": "ask",
        "max_pending_approvals": 7,
        "rules": [{"capability": "send", "effect": "deny"}],
        "expected_rule_ids": rule_ids(&grant),
    });
    let (status, body) = h.put_rules(&grant, draft.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
    let current = h.listed_grant(&id_of(&grant)).await;
    assert_eq!(current["rules"].as_array().unwrap().len(), 2);
    assert_eq!(current["unknown_tool_action"], "deny");
    assert_eq!(current["max_pending_approvals"], 3);

    let mut fresh = draft;
    fresh["expected_rule_ids"] = json!(rule_ids(&current));
    let (status, body) = h.put_rules(&grant, fresh).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved = &body["grant"];
    assert_eq!(saved["rules"].as_array().unwrap().len(), 1);
    assert_eq!(saved["unknown_tool_action"], "ask");
    assert_eq!(saved["max_pending_approvals"], 7);
    assert_eq!(saved["deny_cooldown_seconds"], 300);
    let audited = h.audit_meta("grant.rules_replaced").await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["unknown_tool_action"], "ask");

    // `expected_rule_ids` stays optional, and an identical policy is not a change.
    let again = json!({"rules": [{"capability": "send", "effect": "deny"}]});
    let (status, body) = h.put_rules(&grant, again).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(rule_ids(&body["grant"]), rule_ids(saved));
    assert_eq!(h.audit_meta("grant.rules_replaced").await.len(), 1);
}

#[tokio::test]
async fn invalid_rules_and_settings_are_refused_whole() {
    let (mut h, vault) = Harness::start().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.agent("bot").await;
    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "keep", "effect": "deny"}]),
        )
        .await;
    let ok = json!({"capability": "fine", "effect": "allow"});
    let too_long = "\\*".repeat(129);
    for (bad, expected) in [
        (
            json!({"capability": "read", "effect": "allow", "constraints": {"path": {"prefix": "/x"}}}),
            "arg_prefix",
        ),
        (
            json!({"capability": "read ", "effect": "allow"}),
            "whitespace",
        ),
        (json!({"capability": "", "effect": "allow"}), "1-256"),
        (json!({"capability": too_long, "effect": "allow"}), "1-256"),
        (
            json!({"capability": "a\u{202e}b", "effect": "maybe"}),
            "\\u{202e}",
        ),
    ] {
        let (status, body) = h
            .put_rules(
                &grant,
                json!({"unknown_tool_action": "ask", "rules": [ok, bad]}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(message(&body).starts_with("rules[1]"), "{body}");
        assert!(message(&body).contains(expected), "{body}");
        assert_eq!(body["error"]["details"]["rule_index"], 1);
    }
    let many: Vec<_> = (0..2001)
        .map(|i| json!({"capability": format!("t{i}"), "effect": "deny"}))
        .collect();
    for body in [
        json!({"rules": many}),
        json!({"rules": [], "max_pending_approvals": 0}),
        json!({"rules": [], "deny_cooldown_seconds": -1}),
        json!({"rules": [], "unknown_tool_action": "allow"}),
        json!({"unknown_tool_action": "ask"}),
    ] {
        let (status, _) = h.put_rules(&grant, body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(h.listed_grant(&id_of(&grant)).await, grant);
}

#[tokio::test]
async fn untouched_constraints_survive_a_client_that_cannot_represent_them() {
    let (mut h, vault) = Harness::start().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.agent("bot").await;
    // Not representable as a JavaScript number.
    let constraints = json!({"arg_equals": {"account": 9007199254740993_u64}});
    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "send", "effect": "deny", "constraints": constraints}]),
        )
        .await;
    let id = grant["rules"][0]["id"].clone();
    let from = |id: &Value| {
        json!({"rules": [
            {"capability": "send", "effect": "deny", "constraints_from": id},
            {"capability": "other", "effect": "ask"},
        ]})
    };
    let (status, body) = h.put_rules(&grant, from(&id)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rules = body["grant"]["rules"].as_array().unwrap();
    let send = rules.iter().find(|r| r["capability"] == "send").unwrap();
    assert_eq!(send["constraints"], constraints);

    // That rule was replaced, so its old ID no longer names anything.
    let (status, _) = h.put_rules(&grant, from(&id)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}
