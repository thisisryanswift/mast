//! Editing a Grant's policy through the live router: atomic conditional saves, rule
//! validation, Grant Presets, and coverage of a changing upstream tool catalog.

use std::sync::{Arc, Mutex};

use mast_core::*;
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::{ApprovalRepo, AuditRepo, GrantRepo, ServiceRepo, SqliteStore};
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

    async fn http_service(&mut self, vault: &str, slug: &str, url: &str) -> String {
        let (status, body) = self
            .post(
                &format!("/vaults/{vault}/services"),
                json!({
                    "slug": slug, "display_name": slug, "service_kind": "http_upstream",
                    "upstream_url": url, "auth_mode": "none", "audit_redaction_mode": "keys_only"
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        id_of(&body["service"])
    }

    async fn token(&mut self, agent: &str) -> String {
        let (status, body) = self
            .post(&format!("/agents/{agent}/tokens"), json!({"label": "test"}))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["plaintext_token"].as_str().unwrap().to_owned()
    }

    /// Invites and registers `username`, then switches back. Returns their session and ID.
    async fn invite(&mut self, username: &str) -> (Option<String>, String) {
        let (_, invite) = self.post("/users/invites", json!({"role": "member"})).await;
        let admin = self.cookie.take();
        let (status, body) = self
            .post(
                "/auth/register",
                json!({"invite_token": invite["invite_token"], "username": username,
                       "display_name": username, "password": PASSWORD}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let cookie = std::mem::replace(&mut self.cookie, admin);
        (cookie, id_of(&body["user"]))
    }

    /// One JSON-RPC request as the Agent holding `token`.
    async fn mcp(&self, path: &str, token: &str, method: &str, params: Value) -> Value {
        self.client
            .post(format!("{}{path}", self.base))
            .header("Accept", "application/json, text/event-stream")
            .bearer_auth(token)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn set_catalog(&self, service: &str, tools: Value) {
        let stored = self.stored_service(service).await;
        self.state
            .store
            .update_service_discovered_tools(&stored, Some(&tools.to_string()), 42)
            .await
            .unwrap();
    }

    async fn stored_service(&self, id: &str) -> Service {
        self.state
            .store
            .get_service_by_id(&id.into())
            .await
            .unwrap()
            .unwrap()
    }

    async fn preview(&mut self, service: &str, body: Value) -> Reply {
        self.post(&format!("/services/{service}/policy-preview"), body)
            .await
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
    assert_eq!(
        grant["rules"][0]["constraints_json"],
        r#"{"arg_equals":{"account":9007199254740993}}"#
    );
    let from = |grant: &Value, id: &Value| {
        json!({
            "rules": [
                {"capability": "send", "effect": "deny", "constraints_from": id},
                {"capability": "other", "effect": "ask"},
            ],
            "expected_grant_revision": grant["grant_revision"],
        })
    };
    // A reference means nothing without saying which state of the Grant it points into.
    let mut unbound = from(&grant, &id);
    unbound["expected_grant_revision"] = Value::Null;
    let (status, body) = h.put_rules(&grant, unbound).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = h.put_rules(&grant, from(&grant, &id)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved = body["grant"].clone();
    let rules = saved["rules"].as_array().unwrap();
    let send = rules.iter().find(|r| r["capability"] == "send").unwrap();
    assert_eq!(send["constraints"], constraints);

    // That rule was replaced, so its old ID no longer names anything.
    let (status, _) = h.put_rules(&grant, from(&saved, &id)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Edited constraints travel as text. What a 64-bit integer cannot hold is refused.
    for (field, value, expected) in [
        (
            "constraints_json",
            json!(r#" {"arg_equals": {"account": 9007199254740995}} "#),
            Ok(()),
        ),
        (
            "constraints_json",
            json!(r#"{"arg_equals":{"account":99999999999999999999}}"#),
            Err("64 bits"),
        ),
        ("constraints_json", json!("{"), Err("arg_equals")),
        ("priority", json!(1_u64 << 53), Err("2^53")),
    ] {
        let mut rule = json!({"capability": "send", "effect": "deny"});
        rule[field] = value;
        let (status, body) = h.put_rules(&grant, json!({"rules": [rule]})).await;
        match expected {
            Ok(()) => assert_eq!(
                body["grant"]["rules"][0]["constraints"]["arg_equals"]["account"],
                9007199254740995_u64,
                "{body}"
            ),
            Err(problem) => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
                assert!(message(&body).contains(problem), "{body}");
            }
        }
    }
    let raw = r#"{"rules":[{"capability":"x","effect":"deny","constraints":{"arg_equals":{"n":99999999999999999999}}}]}"#;
    // Refused as sent, before any parser has rounded it.
    let response = h
        .client
        .put(format!("{}/api/v1/grants/{}/rules", h.base, id_of(&grant)))
        .header("X-MAST-CSRF", "1")
        .header(COOKIE, h.cookie.clone().unwrap())
        .body(raw)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let (_, body) = h
        .put_rules(
            &grant,
            json!({"rules": [{"capability": "x", "effect": "deny", "constraints": {}, "constraints_json": "{}"}]}),
        )
        .await;
    assert!(message(&body).contains("only one of"), "{body}");
}

#[tokio::test]
async fn a_deny_is_never_saved_for_a_rounded_number() {
    let (mut h, vault) = Harness::start().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.agent("bot").await;
    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "send", "effect": "allow"}]),
        )
        .await;
    for number in [
        "9007199254740993e0",
        "9007199254740993.0",
        "18446744073709551617e0",
        "-0",
    ] {
        let constraints = format!(r#"{{"arg_equals":{{"id":{number}}}}}"#);
        // As an object exactly as written, and as text.
        let object = format!(
            r#"{{"rules":[{{"capability":"send","effect":"allow"}},
                {{"capability":"send","effect":"deny","constraints":{constraints}}}]}}"#
        );
        let text = json!({"rules": [
            {"capability": "send", "effect": "allow"},
            {"capability": "send", "effect": "deny", "constraints_json": constraints},
        ]});
        for body in [object, text.to_string()] {
            let path = format!("{}/api/v1/grants/{}/rules", h.base, id_of(&grant));
            let request = h.client.put(path).header("X-MAST-CSRF", "1");
            let request = request.header(COOKIE, h.cookie.clone().unwrap());
            let response = request.body(body).send().await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{number}"
            );
            let error: Value = response.json().await.unwrap();
            assert!(message(&error).contains("arg_equals.id"), "{error}");
            assert_eq!(error["error"]["details"]["rule_index"], 1);
        }
    }
    assert_eq!(h.listed_grant(&id_of(&grant)).await, grant);

    // Exact decimals below 2^53 and plain 64-bit integers round-trip bit-for-bit without
    // drifting to neighbouring values (F2).
    for (input, expected_stored) in [
        ("9007199254740991.0", "9007199254740991.0"),
        ("8000000000000001.0", "8000000000000001.0"),
        ("9007199254740991e0", "9007199254740991.0"),
        ("9007199254740991", "9007199254740991"),
    ] {
        let current = h.listed_grant(&id_of(&grant)).await;
        let constraints = format!(r#"{{"arg_equals":{{"id":{input}}}}}"#);
        let (status, updated) = h
            .put_rules(
                &current,
                json!({
                    "expected_grant_revision": current["grant_revision"],
                    "rules": [
                        {"capability": "send", "effect": "allow"},
                        {"capability": "send", "effect": "deny", "constraints_json": constraints},
                    ],
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{input}: {updated}");
        let deny_constraints = |g: &Value| {
            g["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["effect"] == "deny")
                .unwrap()["constraints_json"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let stored = deny_constraints(&updated["grant"]);
        let reloaded = deny_constraints(&h.listed_grant(&id_of(&grant)).await);
        let expected_json = format!(r#"{{"arg_equals":{{"id":{expected_stored}}}}}"#);
        assert_eq!(stored, expected_json, "input={input}");
        assert_eq!(reloaded, expected_json, "reloaded input={input}");
    }

    // Signed-zero Deny removal beside a 0.0 Allow reports loosening over the preview API (F1).
    let zero_service = h
        .mcp_service(&vault, "zero-tools", json!([{"name": "get_a"}]))
        .await;
    let zero_grant = h
        .grant(
            &agent,
            &zero_service,
            json!([
                {"capability": "get_a", "effect": "allow", "constraints_json": r#"{"arg_equals":{"id":0.0}}"#},
                {"capability": "get_a", "effect": "deny", "constraints_json": r#"{"arg_equals":{"id":-0.0}}"#},
            ]),
        )
        .await;
    let (status, preview) = h
        .post(
            &format!("/services/{zero_service}/policy-preview"),
            json!({
                "grant_id": id_of(&zero_grant),
                "rules": [
                    {"capability": "get_a", "effect": "allow", "constraints_json": r#"{"arg_equals":{"id":0.0}}"#},
                ],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["loosens"], true, "{preview}");
    assert_eq!(preview["tools"][0]["change"], "looser", "{preview}");
    assert_eq!(preview["newly_allowed"], json!(["get_a"]), "{preview}");
}

#[tokio::test]
async fn copied_constraints_cannot_multiply_past_the_policy_size_limit() {
    let (mut h, vault) = Harness::start().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.agent("bot").await;
    let large = json!({"arg_equals": {"note": "x".repeat(2000)}});
    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "a", "effect": "deny", "constraints": large}]),
        )
        .await;
    let copies = |count: usize| {
        let id = &grant["rules"][0]["id"];
        let rules: Vec<_> = (0..count)
            .map(|i| json!({"capability": format!("t{i}"), "effect": "deny", "constraints_from": id}))
            .collect();
        json!({"rules": rules, "expected_grant_revision": grant["grant_revision"]})
    };
    // About 40 KB of request that would store over 1 MiB.
    let (status, body) = h.put_rules(&grant, copies(600)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(message(&body).contains("1048576 bytes"), "{body}");
    let mut preview = copies(600);
    preview["grant_id"] = grant["id"].clone();
    let (status, _) = h.preview(&service, preview).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = h.put_rules(&grant, copies(20)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn restoring_and_filling_are_bound_to_the_grant_that_was_reviewed() {
    let (mut h, vault) = Harness::start().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.agent("bot").await;
    let grant = h.grant(&agent, &service, json!([])).await;
    assert_eq!(grant["status"], "active");
    assert_eq!(grant["manageable"], true);
    let path = format!("/grants/{}", id_of(&grant));
    let patch = |body: Value| (Method::PATCH, path.clone(), Some(body));

    // Two editors of an empty rule set: rule IDs cannot tell them apart, the revision can.
    let set_pending = |max| json!({"rules": [], "max_pending_approvals": max, "expected_grant_revision": grant["grant_revision"]});
    assert_eq!(h.put_rules(&grant, set_pending(7)).await.0, StatusCode::OK);
    let (status, _) = h.put_rules(&grant, set_pending(8)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (m, p, b) = patch(
        json!({"deny_cooldown_seconds": 5, "expected_grant_revision": grant["grant_revision"]}),
    );
    assert_eq!(h.send(m, &p, b).await.0, StatusCode::CONFLICT);

    let current = h.listed_grant(&id_of(&grant)).await;
    let (_, body) = h.get(&format!("/services/{service}")).await;
    let reviewed = body["service"]["service_revision"].clone();
    // Revoking needs no revision: it must work whatever else has changed.
    let (m, p, b) = patch(json!({"revoked": true}));
    let (_, body) = h.send(m, &p, b).await;
    let revoked = body["grant"].clone();
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(revoked["max_pending_approvals"], 7);

    let rules = json!([{"capability": "x", "effect": "allow"}]);
    let put = |extra: Value| {
        let mut body = json!({ "rules": rules });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    for (extra, expected) in [
        (
            json!({"expected_grant_revision": current["grant_revision"]}),
            StatusCode::CONFLICT,
        ),
        (
            json!({"expected_grant_revision": current["grant_revision"], "restore": true,
                   "expected_service_revision": reviewed}),
            StatusCode::CONFLICT,
        ),
        (json!({"require_active": true}), StatusCode::CONFLICT),
        (json!({"restore": true}), StatusCode::UNPROCESSABLE_ENTITY),
        (
            json!({"restore": true, "expected_grant_revision": revoked["grant_revision"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"restore": true, "require_active": true}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, body) = h.put_rules(&grant, put(extra.clone())).await;
        assert_eq!(status, expected, "{extra}: {body}");
    }
    let restore = json!({"revoked": false, "expected_grant_revision": revoked["grant_revision"],
                         "expected_service_revision": reviewed});
    for missing in ["expected_grant_revision", "expected_service_revision"] {
        let mut partial = restore.clone();
        partial[missing] = Value::Null;
        let (m, p, b) = patch(partial);
        assert_eq!(h.send(m, &p, b).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // The Service moves to another endpoint. The Grant itself is unchanged, but its rules were
    // never reviewed for the new one.
    let move_to = async |h: &mut Harness, url: &str| {
        let body = json!({ "upstream_url": url });
        let path = format!("/services/{service}");
        let (status, body) = h.send(Method::PATCH, &path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["service"]["service_revision"].clone()
    };
    let moved = move_to(&mut h, "https://other.example.test/mcp").await;
    assert_ne!(moved, reviewed);
    let (m, p, b) = patch(restore.clone());
    assert_eq!(h.send(m, &p, b).await.0, StatusCode::CONFLICT);
    let mut restore = json!({"expected_grant_revision": revoked["grant_revision"],
                             "expected_service_revision": reviewed, "restore": true});
    let (status, _) = h.put_rules(&grant, put(restore.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let still = h.listed_grant(&id_of(&grant)).await;
    assert_eq!(still["grant_revision"], revoked["grant_revision"]);
    assert_eq!(still["status"], "revoked");

    restore["expected_service_revision"] = moved.clone();
    let (status, body) = h.put_rules(&grant, put(restore)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["status"], "active");
    let replaced = h.audit_meta("grant.rules_replaced").await;
    assert_eq!(replaced.last().unwrap()["max_pending_approvals"], 7);

    // The same through PATCH, once it was reviewed for where the Service points now.
    let (m, p, b) = patch(json!({"revoked": true}));
    let (_, body) = h.send(m, &p, b).await;
    let (m, p, b) = patch(json!({
        "revoked": false, "expected_grant_revision": body["grant"]["grant_revision"],
        "expected_service_revision": moved,
    }));
    let (status, body) = h.send(m, &p, b).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["status"], "active");
}

#[tokio::test]
async fn a_policy_reviewed_for_one_endpoint_is_not_saved_for_another() {
    let (mut h, vault) = Harness::start().await;
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "get_a"}]))
        .await;
    let agent = h.agent("bot").await;
    let (_, presets) = h.get(&format!("/services/{service}/presets")).await;
    let reviewed = presets["service_revision"].clone();
    let (_, body) = h.get(&format!("/services/{service}")).await;
    assert_eq!(body["service"]["service_revision"], reviewed);

    let (status, body) = h
        .send(
            Method::PATCH,
            &format!("/services/{service}"),
            Some(json!({"upstream_url": "https://other.example.test/mcp"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new_grant = json!({
        "agent_id": agent, "service_id": service, "expected_service_revision": reviewed,
        "rules": [{"capability": "get_a", "effect": "allow"}],
    });
    let (status, _) = h.post("/grants", new_grant).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let grant = h.grant(&agent, &service, json!([])).await;
    let stale =
        json!({"rules": [], "max_pending_approvals": 9, "expected_service_revision": reviewed});
    assert_eq!(h.put_rules(&grant, stale).await.0, StatusCode::CONFLICT);
    // Tightening does not have to wait for a review of the new catalog.
    let tighten = json!({"rules": [{"capability": "*", "effect": "deny"}]});
    assert_eq!(h.put_rules(&grant, tighten).await.0, StatusCode::OK);
}

#[tokio::test]
async fn previewing_a_draft_reports_effective_changes() {
    let (mut h, vault) = Harness::start().await;
    let service = h
        .mcp_service(
            &vault,
            "tools",
            json!([{"name": "get_a"}, {"name": "get_b"}, {"name": "prompt:x"}]),
        )
        .await;
    let agent = h.agent("bot").await;
    let ask = json!({"capability": "*", "effect": "ask"});
    let grant = h.grant(&agent, &service, json!([ask])).await;
    let draft = |rules: Value| json!({"grant_id": grant["id"], "rules": rules});
    let (status, preview) = h
        .preview(
            &service,
            draft(json!([ask, {"capability": "get_a", "effect": "allow"}])),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["loosens"], true);
    assert_eq!(preview["newly_allowed"], json!(["get_a"]));
    assert_eq!(
        preview["rules"],
        json!([
            {"capability": "*", "effect": "ask", "priority": 100, "conditional": false,
             "pattern": true, "change": "kept", "loosens": false},
            {"capability": "get_a", "effect": "allow", "priority": 100, "conditional": false,
             "pattern": false, "change": "added", "loosens": true},
        ])
    );
    assert_eq!(tool(&preview, "get_a")["after"]["decided_by"], 1);
    assert_eq!(tool(&preview, "get_a")["before"]["decided_by"], 0);
    assert_eq!(preview["grant_revision"], grant["grant_revision"]);
    assert_eq!(preview["catalog"], "ready");
    let get_a = tool(&preview, "get_a");
    assert_eq!(get_a["before"]["effect"], "ask");
    assert_eq!(get_a["after"]["effect"], "allow");
    assert_eq!(get_a["change"], "looser");
    assert_eq!(tool(&preview, "prompt:x")["after"]["refused"], true);
    // Nothing was saved, and an unchanged draft loosens nothing.
    assert_eq!(h.listed_grant(&id_of(&grant)).await, grant);
    let (_, same) = h.preview(&service, draft(json!([ask]))).await;
    assert_eq!(same["loosens"], false);

    // Without a readable catalog, rules are still compared.
    h.set_catalog(&service, json!({"not": "a list"})).await;
    let (_, blind) = h
        .preview(
            &service,
            draft(json!([{"capability": "x", "effect": "allow"}])),
        )
        .await;
    assert_eq!(blind["catalog"], "unreadable");
    assert_eq!(blind["loosens"], true);

    let (bob, _) = h.invite("bob").await;
    h.cookie = bob;
    let (status, _) = h.preview(&service, json!({"rules": []})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn tool<'a>(presets: &'a Value, name: &str) -> &'a Value {
    presets["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("no tool {name}: {presets}"))
}

#[tokio::test]
async fn presets_describe_the_cached_catalog_to_vault_members_only() {
    let (mut h, vault) = Harness::start().await;
    let service = h
        .mcp_service(
            &vault,
            "tools",
            json!([
                {"name": "list_x", "description": "Lists", "input_schema": {"type": "object"},
                 "annotations": {"readOnlyHint": true}},
                {"name": "*"},
                {"name": "delete_repo", "annotations": {"readOnlyHint": true}},
                {"name": "list_secrets"},
                {"name": "prompt:foo"},
            ]),
        )
        .await;
    let path = format!("/services/{service}/presets");
    let (status, presets) = h.get(&path).await;
    assert_eq!(status, StatusCode::OK, "{presets}");
    assert_eq!(presets["service_kind"], "mcp_remote");
    assert_eq!(presets["tools_synced_at"], 42);
    assert_eq!(presets["has_annotations"], true);
    assert_eq!(presets["unknown_tool_action"], "deny");
    assert_eq!(
        presets["supported_presets"],
        json!(["read_only", "read_ask", "ask_all"])
    );
    assert_eq!(
        *tool(&presets, "list_x"),
        json!({
            "name": "list_x", "capability": "list_x", "description": "Lists",
            "annotations": {"readOnlyHint": true},
            "category": "read", "source": "annotation", "flags": [], "supported": true,
            "effects": {"read_only": "allow", "read_ask": "allow", "ask_all": "ask"},
            "callable": true,
        })
    );
    assert_eq!(tool(&presets, "*")["capability"], "\\*");
    let delete = tool(&presets, "delete_repo");
    assert_eq!(delete["category"], "destructive");
    assert_eq!(delete["flags"], json!(["annotation_conflict"]));
    assert_eq!(delete["effects"]["read_ask"], "deny");
    let secrets = tool(&presets, "list_secrets");
    assert_eq!(secrets["flags"], json!(["sensitive_name"]));
    assert_eq!(secrets["effects"]["read_only"], "deny");
    assert_eq!(secrets["effects"]["read_ask"], "ask");
    let reserved = tool(&presets, "prompt:foo");
    assert_eq!(reserved["supported"], false);
    assert_eq!(reserved["callable"], false);
    assert_eq!(reserved["effects"]["ask_all"], Value::Null);

    // With a Grant, each tool says what the saved policy does with it.
    let agent = h.agent("bot").await;
    let grant = h
        .grant(
            &agent,
            &service,
            json!([
                {"capability": "list_*", "effect": "allow"},
                {"capability": "list_x", "effect": "ask"},
            ]),
        )
        .await;
    let (_, for_grant) = h
        .get(&format!(
            "{path}?grant_id={}&preset=read_ask",
            id_of(&grant)
        ))
        .await;
    let list_x = &tool(&for_grant, "list_x")["access"];
    assert_eq!(list_x["covered"], true);
    assert_eq!(list_x["effect"], "allow");
    let decided_by = list_x["decided_by"].as_u64().unwrap() as usize;
    assert_eq!(for_grant["rules"][decided_by]["capability"], "list_*");
    assert_eq!(tool(&for_grant, "delete_repo")["access"]["covered"], false);
    assert_eq!(tool(&for_grant, "prompt:foo")["access"]["refused"], true);

    // Never synced, and unreadable.
    let empty = h.mcp_service(&vault, "empty", json!([])).await;
    let (status, body) = h.get(&format!("/services/{empty}/presets")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["tools"], json!([]));
    assert_eq!(body["has_annotations"], false);
    let foreign = format!("/services/{empty}/presets?grant_id={}", id_of(&grant));
    assert_eq!(h.get(&foreign).await.0, StatusCode::NOT_FOUND);
    h.set_catalog(&empty, json!({"not": "a list"})).await;
    let (status, body) = h.get(&format!("/services/{empty}/presets")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(message(&body).contains("sync tools first"), "{body}");

    // Any member may look; everyone else learns nothing.
    let (bob, bob_id) = h.invite("bob").await;
    let alice = std::mem::replace(&mut h.cookie, bob.clone());
    let (status, _) = h.get(&path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.cookie = alice;
    let (status, body) = h
        .post(
            &format!("/vaults/{vault}/members"),
            json!({"user_id": bob_id, "role": "member"}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    h.cookie = bob;
    assert_eq!(h.get(&path).await, (StatusCode::OK, presets));
    let (status, _) = h.get(&format!("{path}?grant_id={}", id_of(&grant))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    h.cookie = None;
    assert_eq!(h.get(&path).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn presets_work_on_a_locked_vault() {
    let (mut h, _) = Harness::start().await;
    let (status, body) = h
        .post(
            "/vaults",
            json!({"slug": "locked", "display_name": "Locked", "lock_policy": "ram_locked",
                   "master_password": "a separate master password"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let vault = id_of(&body["vault"]);
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "list_x"}]))
        .await;
    let (status, body) = h.post(&format!("/vaults/{vault}/lock"), json!({})).await;
    assert!(status.is_success(), "{body}");
    let (_, listed) = h.get("/vaults").await;
    let locked = listed["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == vault.as_str())
        .unwrap();
    assert_eq!(locked["unlocked"], false);
    let (status, presets) = h.get(&format!("/services/{service}/presets")).await;
    assert_eq!(status, StatusCode::OK, "{presets}");
    assert_eq!(tool(&presets, "list_x")["effects"]["read_only"], "allow");
}

#[tokio::test]
async fn the_http_read_only_preset_allows_nested_reads_and_nothing_else() {
    let (mut h, vault) = Harness::start().await;
    let upstream = axum::Router::new().fallback(|| async { "ok" });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let service = h.http_service(&vault, "api", &url).await;

    let path = format!("/services/{service}/presets");
    let (status, presets) = h.get(&format!("{path}?preset=read_only")).await;
    assert_eq!(status, StatusCode::OK, "{presets}");
    assert_eq!(presets["supported_presets"], json!(["read_only"]));
    assert_eq!(
        presets["read_only"],
        json!([
            {"capability": "GET /**", "effect": "allow"},
            {"capability": "HEAD /**", "effect": "allow"},
        ])
    );
    for preset in ["read_ask", "ask_all"] {
        let (status, body) = h.get(&format!("{path}?preset={preset}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(message(&body).contains("approvals"), "{body}");
    }
    let (status, _) = h.get(&format!("{path}?preset=everything")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let agent = h.agent("bot").await;
    let token = h.token(&agent).await;
    let grant = h
        .grant(&agent, &service, presets["read_only"].clone())
        .await;

    // A Grant ID is checked the same way for either kind of Service.
    let mcp = h.mcp_service(&vault, "mcp", json!([])).await;
    let mcp_grant = h.grant(&agent, &mcp, json!([])).await;
    for (target, id, expected) in [
        (&service, id_of(&grant), StatusCode::OK),
        (&mcp, id_of(&mcp_grant), StatusCode::OK),
        (&service, id_of(&mcp_grant), StatusCode::NOT_FOUND),
        (&mcp, id_of(&grant), StatusCode::NOT_FOUND),
        (&service, "missing".into(), StatusCode::NOT_FOUND),
        (&mcp, "missing".into(), StatusCode::NOT_FOUND),
    ] {
        let path = format!("/services/{target}/presets?grant_id={id}");
        assert_eq!(h.get(&path).await.0, expected, "{path}");
    }
    assert!(grant.get("unreviewed_tool_count").is_none());
    let call = async |method: Method, path: &str| {
        h.client
            .request(method, format!("{}/proxy/personal/api{path}", h.base))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
    };
    // The bare endpoint is the upstream's `/`.
    for path in ["", "/v1", "/v1/items/3"] {
        assert_eq!(call(Method::GET, path).await, StatusCode::OK, "{path}");
        assert_eq!(call(Method::HEAD, path).await, StatusCode::OK, "{path}");
    }
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let status = call(method.clone(), "/v1/items/3").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }

    // No preset makes sense for the remaining kinds.
    let (status, body) = h
        .post(
            &format!("/vaults/{vault}/services"),
            json!({"slug": "login", "display_name": "Login", "service_kind": "generic_secret",
                   "auth_mode": "none", "audit_redaction_mode": "keys_only",
                   "generic_login": {"username": "u", "password": "p"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let secret = id_of(&body["service"]);
    let (status, _) = h.get(&format!("/services/{secret}/presets")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn grants_report_uncovered_tools_only_to_users_who_can_act_on_them() {
    let (mut h, vault) = Harness::start().await;
    let service = h
        .mcp_service(
            &vault,
            "tools",
            json!([{"name": "get_a"}, {"name": "get_b"}, {"name": "send"}, {"name": "*"},
                   {"name": "resource:x"}]),
        )
        .await;
    let agent = h.agent("bot").await;
    let grant = h
        .grant(
            &agent,
            &service,
            json!([{"capability": "get_*", "effect": "allow"}]),
        )
        .await;
    // The reserved name is never callable, so there is nothing to review.
    assert_eq!(grant["unreviewed_tools"], json!(["send", "*"]));
    assert_eq!(grant["unreviewed_tool_count"], 2);
    assert_eq!(h.listed_grant(&id_of(&grant)).await, grant);

    // An explicit Deny is a decision. `\\*` covers the tool `*` and only that.
    let rules = json!([
        {"capability": "send", "effect": "deny"},
        {"capability": "\\*", "effect": "ask"},
    ]);
    let (_, body) = h.put_rules(&grant, json!({"rules": rules})).await;
    assert_eq!(body["grant"]["unreviewed_tools"], json!(["get_a", "get_b"]));

    let (bob, bob_id) = h.invite("bob").await;
    let alice = std::mem::replace(&mut h.cookie, bob.clone());
    let bobs_agent = h.agent("bob-bot").await;
    h.cookie = alice.clone();
    let shared = h.grant(&bobs_agent, &service, json!([])).await;
    assert_eq!(shared["unreviewed_tool_count"], 4);
    h.cookie = bob.clone();
    let inbound = h.listed_grant(&id_of(&shared)).await;
    assert_eq!(inbound["direction"], "inbound");
    assert!(inbound.get("unreviewed_tools").is_none(), "{inbound}");
    assert!(inbound.get("unreviewed_tool_count").is_none());

    // A plain member sees the Service, but cannot change a Grant the owner made.
    h.cookie = alice.clone();
    h.post(
        &format!("/vaults/{vault}/members"),
        json!({"user_id": bob_id, "role": "member"}),
    )
    .await;
    h.cookie = bob;
    let own_agent = h.listed_grant(&id_of(&shared)).await;
    assert_eq!(own_agent["direction"], "self");
    assert_eq!(own_agent["manageable"], false);
    assert!(own_agent.get("unreviewed_tools").is_none(), "{own_agent}");
    // Nor do they see the rules of another User's Agent, however they filter.
    for filter in [
        String::new(),
        format!("?agent_id={agent}"),
        format!("?service_id={service}"),
    ] {
        let (_, body) = h.get(&format!("/grants{filter}")).await;
        let ids: Vec<_> = body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(id_of)
            .collect();
        assert!(!ids.contains(&id_of(&grant)), "{filter}: {body}");
    }
    let bob = std::mem::replace(&mut h.cookie, alice.clone());
    let api = h
        .http_service(&vault, "api", "https://api.example.test")
        .await;
    let api_grant = h.grant(&bobs_agent, &api, json!([])).await;
    h.cookie = bob;
    let (status, _) = h
        .get(&format!(
            "/services/{api}/presets?grant_id={}",
            id_of(&api_grant)
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    h.cookie = alice;

    let mut stored = h
        .state
        .store
        .get_grant_by_id(&id_of(&shared).as_str().into())
        .await
        .unwrap()
        .unwrap();
    for (revoked_at, expires_at) in [(Some(1), None), (None, Some(1))] {
        (stored.revoked_at, stored.expires_at) = (revoked_at, expires_at);
        h.state.store.update_grant(&stored).await.unwrap();
        assert_eq!(
            h.listed_grant(&id_of(&shared)).await["unreviewed_tool_count"],
            0
        );
    }

    // Without a catalog, "no gaps" would be a guess.
    let never_synced = h.mcp_service(&vault, "other", json!("unreadable")).await;
    let unknown = h.grant(&agent, &never_synced, json!([])).await;
    assert!(unknown.get("unreviewed_tool_count").is_none());
}

type Pages = Arc<Mutex<Vec<Value>>>;

/// An MCP server whose `tools/list` serves `pages`, following cursors.
async fn paged_upstream(pages: Pages) -> String {
    gated_upstream(pages, None).await
}

/// Lets a test hold back the first `tools/list` response, already filled with the old tools.
#[derive(Clone, Default)]
struct Gate {
    arrived: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

async fn gated_upstream(pages: Pages, gate: Option<Gate>) -> String {
    use axum::response::IntoResponse;
    let gate = Arc::new(Mutex::new(gate));
    let handler = move |body: String| {
        let (pages, gate) = (pages.clone(), gate.clone());
        async move {
            let rpc: Value = serde_json::from_str(&body).unwrap_or_default();
            let result = match rpc["method"].as_str().unwrap_or_default() {
                "initialize" => json!({"protocolVersion": "2025-03-26", "capabilities": {}}),
                "tools/list" => {
                    let page: usize = rpc["params"]["cursor"]
                        .as_str()
                        .map_or(0, |c| c.parse().unwrap());
                    let result = {
                        let pages = pages.lock().unwrap();
                        let mut result = json!({"tools": pages[page]});
                        if page + 1 < pages.len() {
                            result["nextCursor"] = json!((page + 1).to_string());
                        }
                        result
                    };
                    let gate = gate.lock().unwrap().take();
                    if let Some(gate) = gate {
                        gate.arrived.notify_one();
                        gate.release.notified().await;
                    }
                    result
                }
                "tools/call" | "prompts/get" => json!({"called": rpc["params"]["name"]}),
                _ => return StatusCode::ACCEPTED.into_response(),
            };
            axum::Json(json!({"jsonrpc": "2.0", "id": rpc["id"], "result": result})).into_response()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(axum::routing::post(handler));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn syncing_stores_annotations_records_drift_and_refuses_ambiguous_catalogs() {
    let (mut h, vault) = Harness::start().await;
    let pages: Pages = Arc::new(Mutex::new(vec![
        json!([{"name": "read", "annotations": {"readOnlyHint": true, "destructiveHint": "no",
                                                "title": "Read"}},
               {"name": "gone", "annotations": {"readOnlyHint": 1}}]),
        json!([{"name": "prompt:x"}]),
    ]));
    let url = paged_upstream(pages.clone()).await;
    let (status, body) = h
        .post(
            &format!("/vaults/{vault}/services"),
            json!({"slug": "paged", "display_name": "Paged", "service_kind": "mcp_remote",
                   "upstream_url": &url, "mcp_transport": "streamable_http", "auth_mode": "none",
                   "audit_redaction_mode": "keys_only"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let service = id_of(&body["service"]);
    let sync = format!("/services/{service}/tools/sync");
    let (status, body) = h.post(&sync, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Only real booleans are kept, each on its own.
    assert_eq!(
        body["tools"][0]["annotations"],
        json!({"readOnlyHint": true})
    );
    assert!(body["tools"][1].get("annotations").is_none());
    assert_eq!(
        body["changes"]["added"],
        json!(["read", "gone", "prompt:x"])
    );

    // The same name on two pages: refused, and the previous catalog stays.
    *pages.lock().unwrap() = vec![json!([{"name": "read"}]), json!([{"name": "read"}])];
    let (status, body) = h.post(&sync, json!({})).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    let (_, body) = h.get(&format!("/services/{service}")).await;
    assert_eq!(
        body["service"]["discovered_tools"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    let huge: Vec<_> = (0..2001)
        .map(|i| json!({"name": format!("t{i}")}))
        .collect();
    *pages.lock().unwrap() = vec![json!(huge)];
    let (status, body) = h.post(&sync, json!({})).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(message(&body).contains("too large"), "{body}");

    // An allowed tool that turns destructive stays allowed, so the change is on record.
    *pages.lock().unwrap() = vec![json!([
        {"name": "read", "annotations": {"destructiveHint": true}}, {"name": "new"},
        {"name": "prompt:x"},
    ])];
    h.post(&sync, json!({})).await;
    let synced = h.audit_meta("service.tools_synced").await;
    assert_eq!(synced.len(), 2);
    assert_eq!(
        synced[1],
        json!({"tool_count": 3, "changes": {
            "added": ["new"], "removed": ["gone"], "changed": ["read"], "truncated": false
        }})
    );

    // A rule for the prompt `x` authorizes that prompt, never a tool posing as it.
    let agent = h.agent("bot").await;
    let token = h.token(&agent).await;
    h.grant(
        &agent,
        &service,
        json!([{"capability": "prompt:x", "effect": "allow"}]),
    )
    .await;
    let path = "/mcp/personal/paged";
    let listed = h.mcp(path, &token, "tools/list", json!({})).await;
    assert_eq!(listed["result"]["tools"], json!([]), "{listed}");
    // Not even with a Lease for exactly that capability.
    let stored = h
        .state
        .store
        .get_grant_by_agent_and_service(&agent.as_str().into(), &service.as_str().into())
        .await
        .unwrap()
        .unwrap();
    let approval = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: stored.id.clone(),
        agent_id: stored.agent_id.clone(),
        service_id: stored.service_id.clone(),
        approver_user_id: stored.granted_by_user_id.clone(),
        capability: "prompt:x".into(),
        call_hash: vec![0; 64],
        sanitized_args_json: "{}".into(),
        full_args_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 60_000,
        created_at: now_ms(),
    };
    let url = Some(url.as_str());
    h.state
        .store
        .create_approval_request(&approval, url)
        .await
        .unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id.clone(),
        grant_id: stored.id.clone(),
        capability: "prompt:x".into(),
        call_hash: None,
        remaining_uses: None,
        expires_at: now_ms() + 60_000,
        revoked_at: None,
        created_at: now_ms(),
    };
    h.state.store.create_lease(&lease, url).await.unwrap();
    let called = h
        .mcp(path, &token, "tools/call", json!({"name": "prompt:x"}))
        .await;
    assert_eq!(called["result"]["isError"], true, "{called}");
    assert!(called["result"].get("called").is_none());
    let prompt = h
        .mcp(path, &token, "prompts/get", json!({"name": "x"}))
        .await;
    assert_eq!(prompt["result"]["called"], "x", "{prompt}");
}

#[tokio::test]
async fn a_slow_sync_never_replaces_the_result_of_a_newer_one() {
    let (mut h, vault) = Harness::start().await;
    let tools = |read_only: bool| {
        vec![json!([{"name": "sweep", "annotations": {"readOnlyHint": read_only}}])]
    };
    // Once through an explicit sync, once through a Bundle filling an empty cache.
    for via_bundle in [false, true] {
        let pages: Pages = Arc::new(Mutex::new(tools(true)));
        let gate = Gate::default();
        let url = gated_upstream(pages.clone(), Some(gate.clone())).await;
        let slug = if via_bundle { "bundled" } else { "direct" };
        let (status, body) = h
            .post(
                &format!("/vaults/{vault}/services"),
                json!({"slug": slug, "display_name": slug, "service_kind": "mcp_remote",
                       "upstream_url": url, "mcp_transport": "streamable_http",
                       "auth_mode": "none", "audit_redaction_mode": "keys_only"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let service = id_of(&body["service"]);
        let sync = format!("{}/api/v1/services/{service}/tools/sync", h.base);
        let (client, cookie) = (h.client.clone(), h.cookie.clone().unwrap());
        let sync = || {
            let request = client.post(&sync).header("X-MAST-CSRF", "1");
            request.header(COOKIE, &cookie).send()
        };

        let slow = if via_bundle {
            let agent = h.agent("bundle-bot").await;
            let token = h.token(&agent).await;
            h.grant(
                &agent,
                &service,
                json!([{"capability": "sweep", "effect": "allow"}]),
            )
            .await;
            let (status, body) = h
                .post(
                    "/bundles",
                    json!({"slug": "all", "display_name": "All",
                           "services": [{"service_id": service, "tool_prefix": "s"}]}),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            h.client
                .post(format!("{}/mcp/bundles/all", h.base))
                .header("Accept", "application/json, text/event-stream")
                .bearer_auth(token)
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
                .send()
        } else {
            sync()
        };
        let slow = tokio::spawn(slow);
        gate.arrived.notified().await;

        // The upstream corrects itself, and a second sync picks that up first.
        *pages.lock().unwrap() = tools(false);
        let newer = sync().await.unwrap();
        assert_eq!(newer.status(), StatusCode::OK);
        gate.release.notify_one();
        let slow = slow.await.unwrap().unwrap();
        if via_bundle {
            // The Agent still gets the tools, from the newer catalog.
            let listed: Value = slow.json().await.unwrap();
            assert_eq!(listed["result"]["tools"][0]["name"], "s__sweep", "{listed}");
        } else {
            assert_eq!(slow.status(), StatusCode::CONFLICT);
        }
        let stored = h.stored_service(&service).await;
        let catalog: Value = serde_json::from_str(&stored.discovered_tools_json.unwrap()).unwrap();
        assert_eq!(
            catalog[0]["annotations"]["readOnlyHint"], false,
            "{catalog}"
        );
    }
}
