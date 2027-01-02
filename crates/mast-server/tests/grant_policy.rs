//! Editing a Grant's policy through the live router: atomic conditional saves, rule
//! validation, Grant Presets, and coverage of a changing upstream tool catalog.

use std::sync::{Arc, Mutex};

use mast_core::*;
use mast_store::{ApprovalRepo, AuditRepo, GrantRepo, ServiceRepo};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::agents::rpc;
use common::upstreams::serve;
use common::{Harness, PASSWORD, Reply, id_of, respond};

impl Harness {
    async fn put_rules(&mut self, grant: &Value, body: Value) -> Reply {
        let path = format!("/grants/{}/rules", id_of(grant));
        self.put(&path, body).await
    }

    /// Sends `body` exactly as written, for numbers that a parser would round. It has no
    /// `Content-Type`, and is refused for what it says all the same.
    async fn put_rules_text(&mut self, grant: &Value, body: String) -> Reply {
        let path = format!("/grants/{}/rules", id_of(grant));
        self.send(self.api(Method::PUT, &path).body(body)).await
    }

    /// A Grant that leaves everything but its rules to the defaults.
    async fn default_grant(&mut self, agent: &str, service: &str, rules: Value) -> Value {
        let grant = json!({"agent_id": agent, "service_id": service, "rules": rules});
        let created = self.post("/grants", grant).await;
        created.expect_status(StatusCode::CREATED)["grant"].take()
    }

    /// An `mcp_remote` Service whose cached catalog is `tools` (never contacted).
    async fn mcp_service(&mut self, vault: &str, slug: &str, tools: Value) -> String {
        let service = json!({
            "slug": slug, "display_name": slug, "service_kind": "mcp_remote",
            "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
            "audit_redaction_mode": "keys_only"
        });
        let id = id_of(&self.create_service(vault, service).await);
        self.set_catalog(&id, tools).await;
        id
    }

    async fn http_service(&mut self, vault: &str, slug: &str, url: &str) -> String {
        let service = json!({
            "slug": slug, "display_name": slug, "service_kind": "http_upstream",
            "upstream_url": url, "auth_mode": "none", "audit_redaction_mode": "keys_only"
        });
        id_of(&self.create_service(vault, service).await)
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

    async fn listed_grant(&mut self, id: &str) -> Value {
        let body = self.get("/grants").await.body;
        body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id)
            .unwrap_or_else(|| panic!("no Grant {id}"))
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
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "*"}, {"name": "send"}]))
        .await;
    let agent = h.create_agent("bot").await;

    // The DTO carries the pattern matching only the tool literally named `*`.
    let body = h.get(&format!("/services/{service}")).await.body;
    assert_eq!(body["service"]["discovered_tools"][0]["name"], "*");
    assert_eq!(body["service"]["discovered_tools"][0]["capability"], "\\*");

    let grant = h
        .default_grant(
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
            approval_mode: ApprovalMode::Any,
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
    let body = h
        .put_rules(&grant, draft.clone())
        .await
        .expect_status(StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "conflict");
    let current = h.listed_grant(&id_of(&grant)).await;
    assert_eq!(current["rules"].as_array().unwrap().len(), 2);
    assert_eq!(current["unknown_tool_action"], "deny");
    assert_eq!(current["max_pending_approvals"], 3);

    let mut fresh = draft;
    fresh["expected_rule_ids"] = json!(rule_ids(&current));
    let body = h
        .put_rules(&grant, fresh)
        .await
        .expect_status(StatusCode::OK);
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
    let body = h
        .put_rules(&grant, again)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(rule_ids(&body["grant"]), rule_ids(saved));
    assert_eq!(h.audit_meta("grant.rules_replaced").await.len(), 1);
}

#[tokio::test]
async fn invalid_rules_and_settings_are_refused_whole() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.create_agent("bot").await;
    let grant = h
        .default_grant(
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
        let body = h
            .put_rules(
                &grant,
                json!({"unknown_tool_action": "ask", "rules": [ok, bad]}),
            )
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(message(&body).starts_with("rules[1]"));
        assert!(message(&body).contains(expected));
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
        h.put_rules(&grant, body)
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(
        h.listed_grant(&id_of(&grant)).await == grant,
        "the Grant changed"
    );
}

#[tokio::test]
async fn untouched_constraints_survive_a_client_that_cannot_represent_them() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.create_agent("bot").await;
    // Not representable as a JavaScript number.
    let constraints = json!({"arg_equals": {"account": 9007199254740993_u64}});
    let grant = h
        .default_grant(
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
    h.put_rules(&grant, unbound)
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    let body = h
        .put_rules(&grant, from(&grant, &id))
        .await
        .expect_status(StatusCode::OK);
    let saved = body["grant"].clone();
    let rules = saved["rules"].as_array().unwrap();
    let send = rules.iter().find(|r| r["capability"] == "send").unwrap();
    assert_eq!(send["constraints"], constraints);

    // That rule was replaced, so its old ID no longer names anything.
    h.put_rules(&grant, from(&saved, &id))
        .await
        .expect_status(StatusCode::CONFLICT);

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
        let Reply { status, body, .. } = h.put_rules(&grant, json!({"rules": [rule]})).await;
        match expected {
            Ok(()) => assert_eq!(
                body["grant"]["rules"][0]["constraints"]["arg_equals"]["account"],
                9007199254740995_u64
            ),
            Err(problem) => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                assert!(message(&body).contains(problem));
            }
        }
    }
    let raw = r#"{"rules":[{"capability":"x","effect":"deny","constraints":{"arg_equals":{"n":99999999999999999999}}}]}"#;
    // Refused as sent, before any parser has rounded it.
    h.put_rules_text(&grant, raw.into())
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    let body = h
        .put_rules(
            &grant,
            json!({
                "rules": [{"capability": "x", "effect": "deny", "constraints": {},
                           "constraints_json": "{}"}],
            }),
        )
        .await
        .body;
    assert!(message(&body).contains("only one of"));
}

#[tokio::test]
async fn a_deny_is_never_saved_for_a_rounded_number() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.create_agent("bot").await;
    let grant = h
        .default_grant(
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
            let reply = h.put_rules_text(&grant, body).await;
            assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{number}");
            let error = reply.body;
            assert!(message(&error).contains("arg_equals.id"));
            assert_eq!(error["error"]["details"]["rule_index"], 1);
        }
    }
    assert!(
        h.listed_grant(&id_of(&grant)).await == grant,
        "the Grant changed"
    );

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
        let updated = h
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
        assert_eq!(updated.status, StatusCode::OK, "{input}");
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
        let stored = deny_constraints(&updated.body["grant"]);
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
        .default_grant(
            &agent,
            &zero_service,
            json!([
                {"capability": "get_a", "effect": "allow", "constraints_json": r#"{"arg_equals":{"id":0.0}}"#},
                {"capability": "get_a", "effect": "deny", "constraints_json": r#"{"arg_equals":{"id":-0.0}}"#},
            ]),
        )
        .await;
    let preview = h
        .post(
            &format!("/services/{zero_service}/policy-preview"),
            json!({
                "grant_id": id_of(&zero_grant),
                "rules": [
                    {"capability": "get_a", "effect": "allow",
                     "constraints_json": r#"{"arg_equals":{"id":0.0}}"#},
                ],
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(preview["loosens"], true);
    assert_eq!(preview["tools"][0]["change"], "looser");
    assert_eq!(preview["newly_allowed"], json!(["get_a"]));
}

#[tokio::test]
async fn copied_constraints_cannot_multiply_past_the_policy_size_limit() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.create_agent("bot").await;
    let large = json!({"arg_equals": {"note": "x".repeat(2000)}});
    let grant = h
        .default_grant(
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
    let body = h
        .put_rules(&grant, copies(600))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(message(&body).contains("1048576 bytes"));
    let mut preview = copies(600);
    preview["grant_id"] = grant["id"].clone();
    h.preview(&service, preview)
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    h.put_rules(&grant, copies(20))
        .await
        .expect_status(StatusCode::OK);
}

#[tokio::test]
async fn restoring_and_filling_are_bound_to_the_grant_that_was_reviewed() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h.mcp_service(&vault, "tools", json!([])).await;
    let agent = h.create_agent("bot").await;
    let grant = h.default_grant(&agent, &service, json!([])).await;
    assert_eq!(grant["status"], "active");
    assert_eq!(grant["manageable"], true);
    let path = format!("/grants/{}", id_of(&grant));

    // Two editors of an empty rule set: rule IDs cannot tell them apart, the revision can.
    let set_pending = |max| json!({"rules": [], "max_pending_approvals": max, "expected_grant_revision": grant["grant_revision"]});
    assert_eq!(
        h.put_rules(&grant, set_pending(7)).await.status,
        StatusCode::OK
    );
    h.put_rules(&grant, set_pending(8))
        .await
        .expect_status(StatusCode::CONFLICT);
    let late =
        json!({"deny_cooldown_seconds": 5, "expected_grant_revision": grant["grant_revision"]});
    assert_eq!(h.patch(&path, late).await.status, StatusCode::CONFLICT);

    let current = h.listed_grant(&id_of(&grant)).await;
    let body = h.get(&format!("/services/{service}")).await.body;
    let reviewed = body["service"]["service_revision"].clone();
    // Revoking needs no revision: it must work whatever else has changed.
    let body = h.patch(&path, json!({"revoked": true})).await.body;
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
        let refused = h.put_rules(&grant, put(extra.clone())).await;
        assert_eq!(refused.status, expected, "{extra}");
    }
    let restore = json!({"revoked": false, "expected_grant_revision": revoked["grant_revision"],
                         "expected_service_revision": reviewed});
    for missing in ["expected_grant_revision", "expected_service_revision"] {
        let mut partial = restore.clone();
        partial[missing] = Value::Null;
        assert_eq!(
            h.patch(&path, partial).await.status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    // The Service moves to another endpoint. The Grant itself is unchanged, but its rules were
    // never reviewed for the new one.
    let move_to = async |h: &mut Harness, url: &str| {
        let body = json!({ "upstream_url": url });
        let path = format!("/services/{service}");
        let body = h.patch(&path, body).await.expect_status(StatusCode::OK);
        body["service"]["service_revision"].clone()
    };
    let moved = move_to(&mut h, "https://other.example.test/mcp").await;
    assert_ne!(moved, reviewed);
    assert_eq!(h.patch(&path, restore).await.status, StatusCode::CONFLICT);
    let mut restore = json!({"expected_grant_revision": revoked["grant_revision"],
                             "expected_service_revision": reviewed, "restore": true});
    h.put_rules(&grant, put(restore.clone()))
        .await
        .expect_status(StatusCode::CONFLICT);
    let still = h.listed_grant(&id_of(&grant)).await;
    assert_eq!(still["grant_revision"], revoked["grant_revision"]);
    assert_eq!(still["status"], "revoked");

    restore["expected_service_revision"] = moved.clone();
    let body = h
        .put_rules(&grant, put(restore))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(body["grant"]["status"], "active");
    let replaced = h.audit_meta("grant.rules_replaced").await;
    assert_eq!(replaced.last().unwrap()["max_pending_approvals"], 7);

    // The same through PATCH, once it was reviewed for where the Service points now.
    let body = h.patch(&path, json!({"revoked": true})).await.body;
    let restore = json!({
        "revoked": false, "expected_grant_revision": body["grant"]["grant_revision"],
        "expected_service_revision": moved,
    });
    let body = h.patch(&path, restore).await.expect_status(StatusCode::OK);
    assert_eq!(body["grant"]["status"], "active");
}

#[tokio::test]
async fn a_policy_reviewed_for_one_endpoint_is_not_saved_for_another() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "get_a"}]))
        .await;
    let agent = h.create_agent("bot").await;
    let presets = h.get(&format!("/services/{service}/presets")).await.body;
    let reviewed = presets["service_revision"].clone();
    let body = h.get(&format!("/services/{service}")).await.body;
    assert_eq!(body["service"]["service_revision"], reviewed);

    h.patch(
        &format!("/services/{service}"),
        json!({"upstream_url": "https://other.example.test/mcp"}),
    )
    .await
    .expect_status(StatusCode::OK);
    let new_grant = json!({
        "agent_id": agent, "service_id": service, "expected_service_revision": reviewed,
        "rules": [{"capability": "get_a", "effect": "allow"}],
    });
    h.post("/grants", new_grant)
        .await
        .expect_status(StatusCode::CONFLICT);
    let grant = h.default_grant(&agent, &service, json!([])).await;
    let stale =
        json!({"rules": [], "max_pending_approvals": 9, "expected_service_revision": reviewed});
    assert_eq!(
        h.put_rules(&grant, stale).await.status,
        StatusCode::CONFLICT
    );
    // Tightening does not have to wait for a review of the new catalog.
    let tighten = json!({"rules": [{"capability": "*", "effect": "deny"}]});
    assert_eq!(h.put_rules(&grant, tighten).await.status, StatusCode::OK);
}

#[tokio::test]
async fn previewing_a_draft_reports_effective_changes() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h
        .mcp_service(
            &vault,
            "tools",
            json!([{"name": "get_a"}, {"name": "get_b"}, {"name": "prompt:x"}]),
        )
        .await;
    let agent = h.create_agent("bot").await;
    let ask = json!({"capability": "*", "effect": "ask"});
    let grant = h.default_grant(&agent, &service, json!([ask])).await;
    let draft = |rules: Value| json!({"grant_id": grant["id"], "rules": rules});
    let preview = h
        .preview(
            &service,
            draft(json!([ask, {"capability": "get_a", "effect": "allow"}])),
        )
        .await
        .expect_status(StatusCode::OK);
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
    assert!(
        h.listed_grant(&id_of(&grant)).await == grant,
        "the Grant changed"
    );
    let same = h.preview(&service, draft(json!([ask]))).await.body;
    assert_eq!(same["loosens"], false);

    // Without a readable catalog, rules are still compared.
    h.set_catalog(&service, json!({"not": "a list"})).await;
    let blind = h
        .preview(
            &service,
            draft(json!([{"capability": "x", "effect": "allow"}])),
        )
        .await
        .body;
    assert_eq!(blind["catalog"], "unreadable");
    assert_eq!(blind["loosens"], true);

    let (bob, _, _) = h.invite_user("bob", PASSWORD).await;
    h.cookie = bob;
    h.preview(&service, json!({"rules": []}))
        .await
        .expect_status(StatusCode::NOT_FOUND);
}

fn tool<'a>(presets: &'a Value, name: &str) -> &'a Value {
    presets["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("no tool {name}"))
}

#[tokio::test]
async fn presets_describe_the_cached_catalog_to_vault_members_only() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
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
    let presets = h.get(&path).await.expect_status(StatusCode::OK);
    assert_eq!(presets["service_kind"], "mcp_remote");
    assert_eq!(presets["tools_synced_at"], 42);
    assert_eq!(presets["has_annotations"], true);
    assert_eq!(presets["destructive"], "deny");
    assert_eq!(presets["unknown_tool_action"], "deny");
    assert_eq!(
        presets["supported_presets"],
        json!([
            "read_only",
            "read_ask",
            "ask_all",
            "github",
            "slack",
            "google_workspace",
            "todoist"
        ])
    );
    assert_eq!(
        *tool(&presets, "list_x"),
        json!({
            "name": "list_x", "capability": "list_x", "description": "Lists",
            "annotations": {"readOnlyHint": true},
            "category": "read", "source": "annotation", "flags": [], "supported": true,
            "effects": {
                "read_only": "allow",
                "read_ask": "allow",
                "ask_all": "ask",
                "github": "allow",
                "slack": "allow",
                "google_workspace": "allow",
                "todoist": "allow",
            },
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
    let agent = h.create_agent("bot").await;
    let grant = h
        .default_grant(
            &agent,
            &service,
            json!([
                {"capability": "list_*", "effect": "allow"},
                {"capability": "list_x", "effect": "ask"},
            ]),
        )
        .await;
    let for_grant = h
        .get(&format!(
            "{path}?grant_id={}&preset=read_ask",
            id_of(&grant)
        ))
        .await
        .body;
    let list_x = &tool(&for_grant, "list_x")["access"];
    assert_eq!(list_x["covered"], true);
    assert_eq!(list_x["effect"], "allow");
    let decided_by = list_x["decided_by"].as_u64().unwrap() as usize;
    assert_eq!(for_grant["rules"][decided_by]["capability"], "list_*");
    assert_eq!(tool(&for_grant, "delete_repo")["access"]["covered"], false);
    assert_eq!(tool(&for_grant, "prompt:foo")["access"]["refused"], true);

    // Never synced, and unreadable.
    let empty = h.mcp_service(&vault, "empty", json!([])).await;
    let body = h
        .get(&format!("/services/{empty}/presets"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(body["tools"], json!([]));
    assert_eq!(body["has_annotations"], false);
    let foreign = format!("/services/{empty}/presets?grant_id={}", id_of(&grant));
    assert_eq!(h.get(&foreign).await.status, StatusCode::NOT_FOUND);
    h.set_catalog(&empty, json!({"not": "a list"})).await;
    let body = h
        .get(&format!("/services/{empty}/presets"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(message(&body).contains("sync tools first"));

    // Any member may look; everyone else learns nothing.
    let (bob, bob_id, _) = h.invite_user("bob", PASSWORD).await;
    let alice = std::mem::replace(&mut h.cookie, bob.clone());
    h.get(&path).await.expect_status(StatusCode::NOT_FOUND);
    h.cookie = alice;
    h.add_member(&vault, &bob_id, "member").await;
    h.cookie = bob;
    let shown = h.get(&path).await.expect_status(StatusCode::OK);
    assert!(shown == presets, "a member sees other presets");
    h.get(&format!("{path}?grant_id={}", id_of(&grant)))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    h.cookie = None;
    assert_eq!(h.get(&path).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn presets_work_on_a_locked_vault() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let vault = h
        .create_vault(
            json!({"slug": "locked", "display_name": "Locked", "lock_policy": "ram_locked",
                   "master_password": "a separate master password"}),
        )
        .await;
    let vault = id_of(&vault);
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "list_x"}]))
        .await;
    h.post(&format!("/vaults/{vault}/lock"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    let listed = h.get("/vaults").await.body;
    let locked = listed["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == vault.as_str())
        .unwrap();
    assert_eq!(locked["unlocked"], false);
    let presets = h
        .get(&format!("/services/{service}/presets"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(tool(&presets, "list_x")["effects"]["read_only"], "allow");
}

#[tokio::test]
async fn the_http_read_only_preset_allows_nested_reads_and_nothing_else() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let upstream = axum::Router::new().fallback(|| async { "ok" });
    let url = serve(upstream).await;
    let service = h.http_service(&vault, "api", &url).await;

    let path = format!("/services/{service}/presets");
    let presets = h
        .get(&format!("{path}?preset=read_only"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(presets["supported_presets"], json!(["read_only"]));
    assert_eq!(
        presets["read_only"],
        json!([
            {"capability": "GET /**", "effect": "allow"},
            {"capability": "HEAD /**", "effect": "allow"},
        ])
    );
    for preset in [
        "read_ask",
        "ask_all",
        "github",
        "slack",
        "google_workspace",
        "todoist",
    ] {
        let body = h
            .get(&format!("{path}?preset={preset}"))
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(message(&body).contains("approvals"));
    }
    h.get(&format!("{path}?preset=read_only&destructive=ask"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    h.get(&format!("{path}?preset=everything"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    let agent = h.create_agent("bot").await;
    let token = h.mint_token(&agent).await;
    let grant = h
        .default_grant(&agent, &service, presets["read_only"].clone())
        .await;

    // A Grant ID is checked the same way for either kind of Service.
    let mcp = h.mcp_service(&vault, "mcp", json!([])).await;
    let mcp_grant = h.default_grant(&agent, &mcp, json!([])).await;
    for (target, id, expected) in [
        (&service, id_of(&grant), StatusCode::OK),
        (&mcp, id_of(&mcp_grant), StatusCode::OK),
        (&service, id_of(&mcp_grant), StatusCode::NOT_FOUND),
        (&mcp, id_of(&grant), StatusCode::NOT_FOUND),
        (&service, "missing".into(), StatusCode::NOT_FOUND),
        (&mcp, "missing".into(), StatusCode::NOT_FOUND),
    ] {
        let path = format!("/services/{target}/presets?grant_id={id}");
        assert_eq!(h.get(&path).await.status, expected, "{path}");
    }
    assert!(grant.get("unreviewed_tool_count").is_none());
    let call = async |method: Method, path: &str| {
        let path = format!("/proxy/personal/api{path}");
        h.as_agent(method, &path, &token, None).await.status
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
    let body = h
        .create_service(
            &vault,
            json!({"slug": "login", "display_name": "Login", "service_kind": "generic_secret",
                   "auth_mode": "none", "audit_redaction_mode": "keys_only",
                   "generic_login": {"username": "u", "password": "p"}}),
        )
        .await;
    let secret = id_of(&body);
    h.get(&format!("/services/{secret}/presets"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn grants_report_uncovered_tools_only_to_users_who_can_act_on_them() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h
        .mcp_service(
            &vault,
            "tools",
            json!([{"name": "get_a"}, {"name": "get_b"}, {"name": "send"}, {"name": "*"},
                   {"name": "resource:x"}]),
        )
        .await;
    let agent = h.create_agent("bot").await;
    let grant = h
        .default_grant(
            &agent,
            &service,
            json!([{"capability": "get_*", "effect": "allow"}]),
        )
        .await;
    // The reserved name is never callable, so there is nothing to review.
    assert_eq!(grant["unreviewed_tools"], json!(["send", "*"]));
    assert_eq!(grant["unreviewed_tool_count"], 2);
    assert!(
        h.listed_grant(&id_of(&grant)).await == grant,
        "the Grant changed"
    );

    // An explicit Deny is a decision. `\\*` covers the tool `*` and only that.
    let rules = json!([
        {"capability": "send", "effect": "deny"},
        {"capability": "\\*", "effect": "ask"},
    ]);
    let body = h.put_rules(&grant, json!({"rules": rules})).await.body;
    assert_eq!(body["grant"]["unreviewed_tools"], json!(["get_a", "get_b"]));

    let (bob, bob_id, _) = h.invite_user("bob", PASSWORD).await;
    let alice = std::mem::replace(&mut h.cookie, bob.clone());
    let bobs_agent = h.create_agent("bob-bot").await;
    h.cookie = alice.clone();
    let shared = h.default_grant(&bobs_agent, &service, json!([])).await;
    assert_eq!(shared["unreviewed_tool_count"], 4);
    h.cookie = bob.clone();
    let inbound = h.listed_grant(&id_of(&shared)).await;
    assert_eq!(inbound["direction"], "inbound");
    assert!(inbound.get("unreviewed_tools").is_none());
    assert!(inbound.get("unreviewed_tool_count").is_none());

    // A plain member sees the Service, but cannot change a Grant the owner made.
    h.cookie = alice.clone();
    h.add_member(&vault, &bob_id, "member").await;
    h.cookie = bob;
    let own_agent = h.listed_grant(&id_of(&shared)).await;
    assert_eq!(own_agent["direction"], "self");
    assert_eq!(own_agent["manageable"], false);
    assert!(own_agent.get("unreviewed_tools").is_none());
    // Nor do they see the rules of another User's Agent, however they filter.
    for filter in [
        String::new(),
        format!("?agent_id={agent}"),
        format!("?service_id={service}"),
    ] {
        let body = h.get(&format!("/grants{filter}")).await.body;
        let ids: Vec<_> = body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(id_of)
            .collect();
        assert!(!ids.contains(&id_of(&grant)), "{filter}");
    }
    let bob = std::mem::replace(&mut h.cookie, alice.clone());
    let api = h
        .http_service(&vault, "api", "https://api.example.test")
        .await;
    let api_grant = h.default_grant(&bobs_agent, &api, json!([])).await;
    h.cookie = bob;
    h.get(&format!(
        "/services/{api}/presets?grant_id={}",
        id_of(&api_grant)
    ))
    .await
    .expect_status(StatusCode::FORBIDDEN);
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
    let unknown = h.default_grant(&agent, &never_synced, json!([])).await;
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
    let app = axum::Router::new().fallback(axum::routing::post(handler));
    format!("{}/mcp", serve(app).await)
}

#[tokio::test]
async fn syncing_stores_annotations_records_drift_and_refuses_ambiguous_catalogs() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let pages: Pages = Arc::new(Mutex::new(vec![
        json!([{"name": "read", "annotations": {"readOnlyHint": true, "destructiveHint": "no",
                                                "title": "Read"}},
               {"name": "gone", "annotations": {"readOnlyHint": 1}}]),
        json!([{"name": "prompt:x"}]),
    ]));
    let url = paged_upstream(pages.clone()).await;
    let body = h
        .create_service(
            &vault,
            json!({"slug": "paged", "display_name": "Paged", "service_kind": "mcp_remote",
                   "upstream_url": &url, "mcp_transport": "streamable_http", "auth_mode": "none",
                   "audit_redaction_mode": "keys_only"}),
        )
        .await;
    let service = id_of(&body);
    let sync = format!("/services/{service}/tools/sync");
    let body = h.post(&sync, json!({})).await.expect_status(StatusCode::OK);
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
    h.post(&sync, json!({}))
        .await
        .expect_status(StatusCode::BAD_GATEWAY);
    let body = h.get(&format!("/services/{service}")).await.body;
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
    let body = h
        .post(&sync, json!({}))
        .await
        .expect_status(StatusCode::BAD_GATEWAY);
    assert!(message(&body).contains("too large"));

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
    let agent = h.create_agent("bot").await;
    let token = h.mint_token(&agent).await;
    h.default_grant(
        &agent,
        &service,
        json!([{"capability": "prompt:x", "effect": "allow"}]),
    )
    .await;
    let path = "/mcp/personal/paged";
    let listed = h
        .mcp(path, &token, rpc(1, "tools/list", json!({})), None)
        .await
        .body;
    assert_eq!(listed["result"]["tools"], json!([]));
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
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 60_000,
        created_at: now_ms(),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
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
        .mcp(
            path,
            &token,
            rpc(1, "tools/call", json!({"name": "prompt:x"})),
            None,
        )
        .await
        .body;
    assert_eq!(called["result"]["isError"], true);
    assert!(called["result"].get("called").is_none());
    let prompt = h
        .mcp(
            path,
            &token,
            rpc(1, "prompts/get", json!({"name": "x"})),
            None,
        )
        .await
        .body;
    assert_eq!(prompt["result"]["called"], "x");
}

#[tokio::test]
async fn a_slow_sync_never_replaces_the_result_of_a_newer_one() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let tools = |read_only: bool| {
        vec![json!([{"name": "sweep", "annotations": {"readOnlyHint": read_only}}])]
    };
    // Once through an explicit sync, once through a Bundle filling an empty cache.
    for via_bundle in [false, true] {
        let pages: Pages = Arc::new(Mutex::new(tools(true)));
        let gate = Gate::default();
        let url = gated_upstream(pages.clone(), Some(gate.clone())).await;
        let slug = if via_bundle { "bundled" } else { "direct" };
        let body = h
            .create_service(
                &vault,
                json!({"slug": slug, "display_name": slug, "service_kind": "mcp_remote",
                       "upstream_url": url, "mcp_transport": "streamable_http",
                       "auth_mode": "none", "audit_redaction_mode": "keys_only"}),
            )
            .await;
        let service = id_of(&body);
        let sync = format!("/services/{service}/tools/sync");

        let slow = if via_bundle {
            let agent = h.create_agent("bundle-bot").await;
            let token = h.mint_token(&agent).await;
            h.default_grant(
                &agent,
                &service,
                json!([{"capability": "sweep", "effect": "allow"}]),
            )
            .await;
            h.post(
                "/bundles",
                json!({"slug": "all", "display_name": "All",
                           "services": [{"service_id": service, "tool_prefix": "s"}]}),
            )
            .await
            .expect_status(StatusCode::CREATED);
            let list = rpc(1, "tools/list", json!({}));
            h.mcp_request("/mcp/bundles/all", &token, list, None)
        } else {
            h.api(Method::POST, &sync)
        };
        let slow = tokio::spawn(respond(slow));
        gate.arrived.notified().await;

        // The upstream corrects itself, and a second sync picks that up first.
        *pages.lock().unwrap() = tools(false);
        let newer = respond(h.api(Method::POST, &sync)).await;
        assert_eq!(newer.status(), StatusCode::OK);
        gate.release.notify_one();
        let slow = slow.await.unwrap();
        if via_bundle {
            // The Agent still gets the tools, from the newer catalog.
            let listed = Reply::read(slow).await.body;
            assert_eq!(listed["result"]["tools"][0]["name"], "s__sweep");
        } else {
            assert_eq!(slow.status(), StatusCode::CONFLICT);
        }
        let stored = h.stored_service(&service).await;
        let catalog: Value = serde_json::from_str(&stored.discovered_tools_json.unwrap()).unwrap();
        assert_eq!(catalog[0]["annotations"]["readOnlyHint"], false);
    }
}

/// Policy Rules and catalogs keep exact names, because calls are matched against them. Audit
/// Events are kept for good, so they only get the safe form.
#[tokio::test]
async fn private_names_in_rules_and_catalogs_stay_out_of_audit_events() {
    const PRIVATE: &str = "s3ntinel";
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let pages: Pages = Arc::new(Mutex::new(vec![json!([{"name": "read"}])]));
    let url = paged_upstream(pages.clone()).await;
    let body = h
        .create_service(
            &vault,
            json!({"slug": "paged", "display_name": "Paged", "service_kind": "mcp_remote",
                   "upstream_url": &url, "mcp_transport": "streamable_http", "auth_mode": "none"}),
        )
        .await;
    let service = id_of(&body);
    let agent = h.create_agent("bot").await;

    // As "Promote to Allow" would save them.
    let exact = format!("resource:https://docs.example.com/{PRIVATE}/plan\\?token={PRIVATE}");
    let free_text = format!("the {PRIVATE} plan");
    let rules = |effect: &str| {
        json!([
            {"capability": exact, "effect": effect}, {"capability": free_text, "effect": effect},
            {"capability": "list_*", "effect": "allow"},
        ])
    };
    let audited = |effect: &str| {
        let length = free_text.len();
        json!([
            {"capability": "resource:https://docs.example.com/[redacted]", "effect": effect},
            {"capability": format!("[unusual name: {length} chars]"), "effect": effect},
            {"capability": "list_*", "effect": "allow"},
        ])
    };
    let grant = h.default_grant(&agent, &service, rules("ask")).await;
    let sorted = |rules: &Value| {
        let mut rules = rules.as_array().unwrap().clone();
        rules.sort_by_key(|rule| rule["capability"].to_string());
        rules
    };
    let created = h.audit_meta("grant.created").await;
    assert_eq!(sorted(&created[0]["rules"]), sorted(&audited("ask")));
    let body = h
        .put_rules(&grant, json!({"rules": rules("deny")}))
        .await
        .expect_status(StatusCode::OK);
    let replaced = h.audit_meta("grant.rules_replaced").await;
    assert_eq!(sorted(&replaced[0]["rules"]), sorted(&audited("deny")));
    // The rules themselves are exact.
    let saved = body["grant"]["rules"].to_string();
    assert_eq!(saved.matches(PRIVATE).count(), 3, "{saved}");

    let sync = format!("/services/{service}/tools/sync");
    h.post(&sync, json!({})).await.expect_status(StatusCode::OK);
    let token_like = format!("ghp_{PRIVATE}");
    *pages.lock().unwrap() = vec![json!([{"name": free_text}, {"name": token_like}])];
    let body = h.post(&sync, json!({})).await.expect_status(StatusCode::OK);
    assert_eq!(body["changes"]["added"], json!([free_text, token_like]));
    *pages.lock().unwrap() = vec![json!([
        {"name": free_text, "description": "changed"}, {"name": "read"},
    ])];
    h.post(&sync, json!({})).await.expect_status(StatusCode::OK);
    let synced = h.audit_meta("service.tools_synced").await;
    let described = format!("[unusual name: {} chars]", free_text.len());
    assert_eq!(
        synced[1]["changes"]["added"],
        json!([described, "[REDACTED]"])
    );
    assert_eq!(synced[2]["changes"]["removed"], json!(["[REDACTED]"]));
    assert_eq!(synced[2]["changes"]["changed"], json!([described]));

    let events = h.state.store.list_all_audit_events_ordered().await.unwrap();
    assert!(!format!("{events:?}").contains(PRIVATE));
}

#[tokio::test]
async fn curated_presets_and_destructive_mode_enforce_fail_closed_defaults() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let catalog = json!([
        {"name": "find-tasks", "annotations": {"readOnlyHint": true, "destructiveHint": false}},
        {"name": "user-info"},
        {"name": "todoist_filter_tasks"},
        {"name": "update-tasks", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "complete-tasks", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "delete-object", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "slack_read_channel"},
        {"name": "slack_search_public_and_private"},
        {"name": "conversations_history"},
        {"name": "slack_send_message", "annotations": {"readOnlyHint": false, "destructiveHint": false}},
        {"name": "slack_update_canvas", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "slack_unpin_message", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "slack_delete_message", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
        {"name": "list_issues"},
        {"name": "pull_request_read"},
        {"name": "list_secret_scanning_alerts", "annotations": {"readOnlyHint": true, "destructiveHint": false}},
        {"name": "cancel_workflow_run"},
        {"name": "create_or_update_file"},
        {"name": "delete_repository"},
        {"name": "update_branch_protection"},
        {"name": "gmail_search_messages"},
        {"name": "drive_list_shared_drives"},
        {"name": "gmail_send_message"},
        {"name": "docs_batch_update"},
        {"name": "drive_share_file"},
        {"name": "drive_delete_file"},
        {"name": "*"},
        {"name": "prompt:inject"},
    ]);
    let service = h.mcp_service(&vault, "curated", catalog).await;
    let base = format!("/services/{service}/presets");

    // 1. Default destructive=deny vs explicit destructive=ask.
    let deny_mode = h.get(&base).await.expect_status(StatusCode::OK);
    let ask_mode = h
        .get(&format!("{base}?preset=read_ask&destructive=ask"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(deny_mode["destructive"], "deny");
    assert_eq!(ask_mode["destructive"], "ask");
    assert_eq!(deny_mode["unknown_tool_action"], "deny");
    assert_eq!(ask_mode["unknown_tool_action"], "deny");

    for routine_destructive in [
        "update-tasks",
        "complete-tasks",
        "slack_update_canvas",
        "slack_unpin_message",
    ] {
        assert_eq!(
            tool(&deny_mode, routine_destructive)["effects"]["read_ask"],
            "deny",
            "{routine_destructive}"
        );
        assert_eq!(
            tool(&ask_mode, routine_destructive)["effects"]["read_ask"],
            "ask",
            "{routine_destructive}"
        );
    }

    // 2. Curated presets with default destructive=deny.
    assert_eq!(tool(&deny_mode, "user-info")["effects"]["todoist"], "allow");
    assert_eq!(
        tool(&deny_mode, "todoist_filter_tasks")["effects"]["todoist"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "update-tasks")["effects"]["todoist"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "complete-tasks")["effects"]["todoist"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "delete-object")["effects"]["todoist"],
        "deny"
    );
    assert_eq!(
        tool(&ask_mode, "delete-object")["effects"]["todoist"],
        "ask"
    );

    assert_eq!(
        tool(&deny_mode, "slack_read_channel")["effects"]["slack"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "slack_search_public_and_private")["effects"]["slack"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "conversations_history")["effects"]["slack"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "slack_update_canvas")["effects"]["slack"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "slack_unpin_message")["effects"]["slack"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "slack_delete_message")["effects"]["slack"],
        "deny"
    );
    assert_eq!(
        tool(&ask_mode, "slack_delete_message")["effects"]["slack"],
        "ask"
    );

    assert_eq!(
        tool(&deny_mode, "pull_request_read")["effects"]["github"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "list_secret_scanning_alerts")["effects"]["github"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "cancel_workflow_run")["effects"]["github"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "create_or_update_file")["effects"]["github"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "delete_repository")["effects"]["github"],
        "deny"
    );
    assert_eq!(
        tool(&deny_mode, "update_branch_protection")["effects"]["github"],
        "deny"
    );

    assert_eq!(
        tool(&deny_mode, "drive_list_shared_drives")["effects"]["google_workspace"],
        "allow"
    );
    assert_eq!(
        tool(&deny_mode, "gmail_send_message")["effects"]["google_workspace"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "docs_batch_update")["effects"]["google_workspace"],
        "ask"
    );
    assert_eq!(
        tool(&deny_mode, "drive_share_file")["effects"]["google_workspace"],
        "deny"
    );
    assert_eq!(
        tool(&deny_mode, "drive_delete_file")["effects"]["google_workspace"],
        "deny"
    );

    // Zero blind wildcard `allow`s and reserved names never receive rules.
    let star = tool(&deny_mode, "*");
    assert_eq!(star["capability"], "\\*");
    for preset in [
        "read_only",
        "read_ask",
        "ask_all",
        "github",
        "slack",
        "google_workspace",
        "todoist",
    ] {
        assert_ne!(star["effects"][preset], "allow", "star under {preset}");
        assert_eq!(
            tool(&deny_mode, "prompt:inject")["effects"][preset],
            Value::Null
        );
        h.get(&format!("{base}?preset={preset}"))
            .await
            .expect_status(StatusCode::OK);
    }

    // 3. Fail-closed 422 on unknown preset names, unknown destructive modes, or incompatible combos.
    for bad_query in [
        "preset=linear",
        "preset=allow_all",
        "preset=read-ask",
        "preset=google-workspace",
        "destructive=allow",
        "destructive=true",
        "preset=read_only&destructive=ask",
        "preset=ask_all&destructive=ask",
    ] {
        let err = h
            .get(&format!("{base}?{bad_query}"))
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err["error"]["code"], "validation_error", "{bad_query}");
    }
}

#[tokio::test]
async fn mcp_router_returns_405_on_stateless_service_get_delete_and_bundle_get_delete() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let service = h
        .mcp_service(&vault, "tools", json!([{"name": "read"}]))
        .await;
    let (agent, token) = h.agent_with_token("bot").await;
    let (_, ungranted_token) = h.agent_with_token("ungranted-bot").await;
    h.grant(
        &agent,
        &service,
        json!([{"capability": "read", "effect": "allow"}]),
    )
    .await;
    h.post(
        "/bundles",
        json!({
            "slug": "ops-bundle",
            "display_name": "Ops Bundle",
            "services": [{"service_id": service, "tool_prefix": "t"}]
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    // Stateless 2026-07-28 GET and DELETE (without session) on single-Service route -> 405 Method Not Allowed.
    for method in [Method::GET, Method::DELETE] {
        let reply = Reply::read(
            respond(
                h.agent_request(method.clone(), "/mcp/personal/tools", &token)
                    .header("MCP-Protocol-Version", "2026-07-28"),
            )
            .await,
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "service {method}"
        );
        assert_eq!(reply.headers["allow"], "POST");
    }
    // Legacy DELETE without 2026-07-28 header and without session -> 404 Not Found.
    let legacy_del = h
        .as_agent(Method::DELETE, "/mcp/personal/tools", &token, None)
        .await;
    assert_eq!(legacy_del.status, StatusCode::NOT_FOUND);

    // Bundle GET and DELETE -> 405 Method Not Allowed (for both `/mcp/bundles/:slug` and `/mcp/u/:user/bundles/:slug`),
    // while unauthenticated / ungranted Bundle GET/DELETE fail closed with 401 / 403 first.
    for path in ["/mcp/bundles/ops-bundle", "/mcp/u/alice/bundles/ops-bundle"] {
        for method in [Method::GET, Method::DELETE] {
            let unauth =
                Reply::read(respond(h.client.request(method.clone(), h.url(path))).await).await;
            assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

            let ungranted = h
                .as_agent(method.clone(), path, &ungranted_token, None)
                .await;
            assert_eq!(ungranted.status, StatusCode::FORBIDDEN);

            let reply = h.as_agent(method.clone(), path, &token, None).await;
            assert_eq!(
                reply.status,
                StatusCode::METHOD_NOT_ALLOWED,
                "bundle {method} {path}"
            );
            assert_eq!(reply.headers["allow"], "POST");
        }
    }
}
