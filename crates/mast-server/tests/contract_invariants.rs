//! Rules of `docs/api-contract.md` that hold across endpoints: what a `PATCH` refuses, what is
//! never read back, whom MAST refuses, how text is measured, and which Origins it accepts.
//!
//! Failures name the case, and never print a response.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use reqwest::header::ORIGIN;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::agents::rpc;
use common::upstreams::{loopback, serve};
use common::{Cookie, Harness, PASSWORD, Reply, id_of};

const BOB_PASSWORD: &str = "bob-password-123456";
const SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

fn mcp_service(slug: &str) -> Value {
    json!({ "slug": slug, "display_name": "MCP", "service_kind": "mcp_remote",
            "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none" })
}

fn is_validation_error(reply: &Reply) -> bool {
    matches!(
        reply.status,
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
    ) && reply.body["error"]["code"] == "validation_error"
}

// ---- PATCH ----

/// An endpoint, and what is known about its fields.
struct Patch {
    path: String,
    /// Lists what `path` changes, to see that a refusal changed nothing.
    list: String,
    /// A change that is fine by itself.
    valid: Value,
    /// Every field that has no meaning for `null`.
    non_nullable: &'static [&'static str],
    /// An edit of nothing is refused. Of a Service it is not, as by `edit-preview`.
    refuses_empty: bool,
    /// As many values as the endpoint has fields, in the order they are declared.
    positional: Value,
}

async fn patch_endpoints(h: &mut Harness) -> Vec<Patch> {
    let (_, vault) = h.setup_admin().await;
    let (_, bob, _) = h.invite_user("bob", BOB_PASSWORD).await;
    h.post(
        &format!("/vaults/{vault}/members"),
        json!({ "user_id": bob, "role": "member" }),
    )
    .await
    .expect_status(StatusCode::CREATED);
    let agent = h.create_agent("laptop").await;
    let service = id_of(&h.create_service(&vault, mcp_service("dns")).await);
    let grant = h
        .post(
            "/grants",
            json!({ "agent_id": agent, "service_id": service }),
        )
        .await;
    let grant = id_of(&grant.expect_status(StatusCode::CREATED)["grant"]);
    let bundle = json!({ "slug": "tools", "display_name": "Tools",
                         "services": [{ "service_id": service, "tool_prefix": "dns" }] });
    let bundle = h.post("/bundles", bundle).await;
    let bundle = id_of(&bundle.expect_status(StatusCode::CREATED)["bundle"]);
    let channel = json!({ "kind": "webhook", "display_name": "Hook",
                          "config": { "url": "https://hooks.example.test/x" } });
    let channel = h.post("/notifications/channels", channel).await;
    let channel = id_of(&channel.expect_status(StatusCode::CREATED)["channel"]);
    let valid = json!({ "display_name": "Renamed" });
    vec![
        Patch {
            path: format!("/vaults/{vault}"),
            list: "/vaults".into(),
            valid: valid.clone(),
            // `auto_lock_seconds: null` disables the idle timer.
            non_nullable: &["display_name", "unmatched_host_policy"],
            refuses_empty: true,
            positional: json!(["Renamed", null, null]),
        },
        Patch {
            path: format!("/vaults/{vault}/members/{bob}"),
            list: format!("/vaults/{vault}/members"),
            valid: json!({ "role": "editor" }),
            non_nullable: &["role"],
            refuses_empty: true,
            positional: json!(["editor"]),
        },
        Patch {
            path: format!("/grants/{grant}"),
            list: "/grants".into(),
            valid: json!({ "max_pending_approvals": 5 }),
            non_nullable: &[
                "unknown_tool_action",
                "max_pending_approvals",
                "deny_cooldown_seconds",
                "revoked",
                "expected_grant_revision",
                "expected_service_revision",
            ],
            refuses_empty: false,
            positional: json!(["deny", 5, 300, false, null, null]),
        },
        Patch {
            path: format!("/users/{bob}"),
            list: "/users".into(),
            valid: valid.clone(),
            // `email: null` clears the email.
            non_nullable: &["display_name", "role", "disabled"],
            refuses_empty: true,
            positional: json!(["Renamed", null, null, null]),
        },
        Patch {
            path: format!("/agents/{agent}"),
            list: "/agents".into(),
            valid: valid.clone(),
            non_nullable: &["display_name", "description", "disabled"],
            refuses_empty: true,
            positional: json!(["Renamed", null, null]),
        },
        Patch {
            path: format!("/services/{service}"),
            list: format!("/vaults/{vault}/services"),
            valid: valid.clone(),
            non_nullable: &[
                "display_name",
                "upstream_url",
                "mcp_transport",
                "audit_redaction_mode",
                "enabled",
                "proxy_config",
                "oauth_client",
                "expected_service_revision",
            ],
            refuses_empty: false,
            positional: json!(["Renamed", null, null, null, null, null, null, null]),
        },
        Patch {
            path: format!("/bundles/{bundle}"),
            list: "/bundles".into(),
            valid: valid.clone(),
            non_nullable: &["display_name", "description", "services"],
            refuses_empty: true,
            positional: json!(["Renamed", null, null]),
        },
        Patch {
            path: format!("/notifications/channels/{channel}"),
            list: "/notifications/channels".into(),
            valid,
            non_nullable: &["display_name", "enabled", "config"],
            refuses_empty: true,
            positional: json!(["Renamed", null, null]),
        },
    ]
}

impl Patch {
    /// What the endpoint has to refuse, each with a name.
    fn malformed(&self) -> Vec<(String, Value)> {
        let with_valid = |field: &str, value: Value| {
            let mut body = self.valid.clone();
            body[field] = value;
            body
        };
        let mut cases = vec![
            ("an unknown field".to_owned(), json!({ "bogus": 1 })),
            (
                "an unknown field and a valid one".into(),
                with_valid("bogus", json!(1)),
            ),
            ("an empty array".into(), json!([])),
            ("its fields as an array".into(), self.positional.clone()),
            ("null".into(), json!(null)),
            ("a string".into(), json!("display_name")),
        ];
        if self.refuses_empty {
            cases.push(("no field".into(), json!({})));
        }
        for field in self.non_nullable {
            cases.push((format!("{field}: null"), json!({ *field: null })));
            if self.valid.get(field).is_none() {
                cases.push((
                    format!("{field}: null and a valid field"),
                    with_valid(field, json!(null)),
                ));
            }
        }
        cases
    }
}

#[tokio::test]
async fn a_malformed_patch_is_refused_and_changes_nothing() {
    let mut h = Harness::start().await;
    let mut accepted = Vec::new();
    for endpoint in patch_endpoints(&mut h).await {
        for (case, body) in endpoint.malformed() {
            let before = h.get(&endpoint.list).await.expect_status(StatusCode::OK);
            let audit_before = h.get("/audit").await.expect_status(StatusCode::OK);
            let reply = h.patch(&endpoint.path, body).await;
            let after = h.get(&endpoint.list).await.expect_status(StatusCode::OK);
            let audit_after = h.get("/audit").await.expect_status(StatusCode::OK);
            if !is_validation_error(&reply) || before != after || audit_before != audit_after {
                accepted.push(format!("{}: {case}: {}", endpoint.list, reply.status));
            }
        }
        // Otherwise the refusals could be about anything.
        h.patch(&endpoint.path, endpoint.valid.clone())
            .await
            .expect_status(StatusCode::OK);
    }
    assert!(accepted.is_empty(), "accepted:\n{}", accepted.join("\n"));

    // Nullable `auto_lock_seconds` on Vault PATCH remains explicit-null clearable.
    let vaults = h.get("/vaults").await.expect_status(StatusCode::OK);
    let vault_id = id_of(&vaults["vaults"][0]);
    h.patch(
        &format!("/vaults/{vault_id}"),
        json!({ "auto_lock_seconds": 300 }),
    )
    .await
    .expect_status(StatusCode::OK);
    let cleared = h
        .patch(
            &format!("/vaults/{vault_id}"),
            json!({ "auto_lock_seconds": null }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert!(cleared["vault"]["auto_lock_seconds"].is_null());
}

#[tokio::test]
async fn a_preview_and_a_patch_of_a_service_agree_on_what_is_malformed() {
    let mut h = Harness::start().await;
    let endpoints = patch_endpoints(&mut h).await;
    let service = endpoints.iter().find(|e| e.path.starts_with("/services/"));
    let service = service.expect("a Service to edit");
    let preview = format!("{}/edit-preview", service.path);
    let before = h.get(&service.path).await.expect_status(StatusCode::OK);

    // Nothing to change, and so nothing to refuse.
    let previewed = h.post(&preview, json!({})).await;
    previewed.expect_status(StatusCode::OK);
    let patched = h.patch(&service.path, json!({})).await;
    let patched = patched.expect_status(StatusCode::OK);
    assert!(patched == before, "the answer shows a change");

    for (case, body) in service.malformed() {
        for reply in [
            h.post(&preview, body.clone()).await,
            h.patch(&service.path, body).await,
        ] {
            assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{case}");
            assert!(is_validation_error(&reply), "{case}");
        }
    }
    let after = h.get(&service.path).await.expect_status(StatusCode::OK);
    assert!(after == before, "the Service changed");
}

// ---- Secrets ----

/// A part of every secret below. Nothing that is not secret contains it.
const CANARY: &str = "c4nary";

/// Fails if `text` has a canary. Names `place`, and not what was found.
#[track_caller]
fn assert_no_canary(text: &str, place: &str) {
    let leaks = text.to_ascii_lowercase().contains(CANARY);
    assert!(!leaks, "{place} contains a part of a secret");
}

/// Of each channel kind: its name and configuration, with a secret wherever there can be one.
/// They deliver to `authority`, so that `/test` can be made to fail.
fn secret_channels(authority: &str) -> [(&'static str, Value); 3] {
    let url = |place: &str| {
        format!(
            "http://{place}-user-c4nary:{place}-pass-c4nary@{authority}\
             /{place}-path-c4nary/in?key={place}-query-c4nary"
        )
    };
    [
        (
            "ntfy",
            json!({ "server_url": format!("http://{authority}"), "topic": "mast-topic-c4nary",
                    "access_token": "tk_ntfy_c4nary", "allow_loopback": true }),
        ),
        (
            "webhook",
            json!({ "url": url("hook"), "hmac_secret": "hmac-c4nary-hmac",
                    "allow_loopback": true }),
        ),
        (
            "matrix",
            json!({ "webhook_url": url("matrix"), "access_token": "syt_c4nary_matrix",
                    "allow_loopback": true }),
        ),
    ]
}

#[tokio::test]
async fn no_secret_of_a_notification_channel_is_read_back() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    // Nothing listens there once this is dropped, and the error of a failed connection names
    // the URL unless MAST takes it out.
    let authority = loopback().await.local_addr().unwrap().to_string();
    let channels = secret_channels(&authority);
    for (kind, config) in &channels {
        let channel = json!({ "kind": kind, "display_name": kind, "config": config });
        let created = h.post("/notifications/channels", channel).await;
        let created = created.expect_status(StatusCode::CREATED);
        assert_no_canary(&created.to_string(), &format!("POST of {kind}"));
        assert_eq!(created["channel"]["has_secret"], true, "{kind}");
        let path = format!("/notifications/channels/{}", id_of(&created["channel"]));

        let tested = h.post(&format!("{path}/test"), json!({})).await;
        let tested = tested.expect_status(StatusCode::OK);
        assert_eq!(tested["delivered"], false, "{kind}");
        assert_no_canary(&tested.to_string(), &format!("the test of {kind}"));

        // Accepted, and refused for a field next to the secrets, for the secrets' type, and for
        // sending them somewhere else.
        let mut unknown = config.clone();
        unknown["bogus"] = json!("bogus-c4nary");
        let wrong_type = json!({ "access_token": ["c4nary"], "hmac_secret": ["c4nary"] });
        let mut moved = json!({ "server_url": "ftp://c4nary:c4nary@example.test/c4nary" });
        if *kind != "ntfy" {
            let url = moved["server_url"].take();
            moved = json!({ "webhook_url": url });
        }
        for (case, config, accepted) in [
            ("the same again", config.clone(), true),
            ("an unknown field", unknown, false),
            ("secrets of the wrong type", wrong_type, false),
            ("an unusable URL", moved, false),
        ] {
            let reply = h.patch(&path, json!({ "config": config })).await;
            assert_eq!(reply.status == StatusCode::OK, accepted, "{kind}: {case}");
            assert_no_canary(&reply.body.to_string(), &format!("{kind}: {case}"));
        }
    }
    let listed = h.get("/notifications/channels").await;
    let listed = listed.expect_status(StatusCode::OK);
    assert_eq!(
        listed["channels"].as_array().map(Vec::len),
        Some(channels.len())
    );
    assert_no_canary(&listed.to_string(), "GET /notifications/channels");
    let audit = h.audit_text().await;
    for event in [
        "notification.channel_created",
        "notification.channel_updated",
    ] {
        assert!(audit.contains(event), "no {event} to look at");
    }
    assert_no_canary(&audit, "GET /audit");
}

#[tokio::test]
async fn no_secret_of_a_service_is_read_back() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let create = format!("/vaults/{vault}/services");
    let header = json!({
        "slug": "api", "display_name": "API", "service_kind": "http_upstream",
        "upstream_url": "https://api.example.test", "auth_mode": "static_header",
        // `credential_hint` shows the last four characters.
        "static_secret": { "header_name": "X-Api-Key", "value": "sk-header-c4nary-value-0000" },
    });
    let oauth = json!({
        "slug": "mcp", "display_name": "MCP", "service_kind": "mcp_remote",
        "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "oauth21",
        "oauth_client": {
            "client_id": "client-alpha", "client_secret": "oauth-c4nary-secret",
            "authorize_url": "https://auth.example.test/authorize",
            "token_url": "https://auth.example.test/token",
        },
    });
    for (service, secret, rotation) in [
        (
            &header,
            "static_secret",
            json!({ "static_secret": { "header_name": "X-Api-Key",
                                       "value": "sk-rotated-c4nary-value-0000" } }),
        ),
        (&oauth, "oauth_client", Value::Null),
    ] {
        let slug = service["slug"].as_str().unwrap();
        let created = h.post(&create, service.clone()).await;
        let created = created.expect_status(StatusCode::CREATED);
        assert_no_canary(&created.to_string(), &format!("POST of {slug}"));
        let path = format!("/services/{}", id_of(&created["service"]));

        if secret == "oauth_client" {
            assert_eq!(created["service"][secret]["has_client_secret"], true);
            let start = json!({ "callback_mode": "paste_redirect" });
            let started = h.post(&format!("{path}/oauth/start"), start).await;
            let started = started.expect_status(StatusCode::OK);
            assert_no_canary(&started.to_string(), "OAuth start");
            let patched = h.patch(&path, json!({ secret: service[secret] })).await;
            let patched = patched.expect_status(StatusCode::OK);
            assert_no_canary(&patched.to_string(), "PATCH of the OAuth client");
        } else {
            assert_eq!(created["service"]["has_credential"], true);
            let rotated = h.put(&format!("{path}/credential"), rotation).await;
            let rotated = rotated.expect_status(StatusCode::OK);
            assert_no_canary(&rotated.to_string(), "PUT of the static secret");
        }

        // Errors about a request with secrets in it, and about secrets in the wrong place.
        let changed = |change: fn(&mut Value)| {
            let mut body = service.clone();
            body["slug"] = json!("other");
            change(&mut body);
            body
        };
        for (case, body, status) in [
            ("a taken slug", service.clone(), StatusCode::CONFLICT),
            (
                "an unknown kind",
                changed(|body| body["service_kind"] = json!("kind-c4nary")),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "secrets in the URL",
                changed(|body| body["upstream_url"] = json!("https://u:c4nary@api.example.test")),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "a secret of the wrong type",
                changed(|body| {
                    body["static_secret"] = json!("c4nary");
                    body["oauth_client"] = json!("c4nary");
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let refused = h.post(&create, body).await;
            assert_eq!(refused.status, status, "{slug}: {case}");
            assert_no_canary(&refused.body.to_string(), &format!("{slug}: {case}"));
        }
        let shown = h.get(&path).await.expect_status(StatusCode::OK);
        assert_no_canary(&shown.to_string(), &format!("GET of {slug}"));
    }
    let listed = h.get(&create).await.expect_status(StatusCode::OK);
    assert_eq!(listed["services"].as_array().map(Vec::len), Some(2));
    assert_no_canary(&listed.to_string(), "GET of the Services");
    let audit = h.audit_text().await;
    for event in ["service.created", "service.updated", "credential.rotated"] {
        assert!(audit.contains(event), "no {event} to look at");
    }
    assert_no_canary(&audit, "GET /audit");
}

// ---- Roles and disabled principals ----

#[tokio::test]
async fn a_member_edits_their_own_profile_and_nobody_elses_or_their_role() {
    let mut h = Harness::start().await;
    let (alice, _) = h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (_, carol_id, _) = h.invite_user("carol", BOB_PASSWORD).await;
    let admin = std::mem::replace(&mut h.cookie, bob);
    let own = format!("/users/{bob_id}");

    let forbidden = async |h: &mut Harness, case: &str, path: &str, change: Value| {
        let refused = h.patch(path, change).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{case}");
        refused.body["error"]["code"].clone()
    };
    h.set_step_up_age(24 * 60 * 60 * 1000).await;
    let profile = json!({ "display_name": "Bob B.", "email": "bob@example.test" });
    let stale = forbidden(&mut h, "without step-up", &own, profile.clone()).await;
    assert_eq!(stale, "step_up_required");

    h.set_step_up_age(0).await;
    let updated = h.patch(&own, profile.clone()).await;
    let updated = updated.expect_status(StatusCode::OK);
    for field in ["display_name", "email"] {
        assert_eq!(updated["user"][field], profile[field]);
    }

    let admin_path = format!("/users/{alice}");
    let other_path = format!("/users/{carol_id}");
    for (case, path, change) in [
        ("an admin", &admin_path, json!({ "display_name": "X" })),
        ("a member", &other_path, json!({ "email": null })),
        ("another's role", &other_path, json!({ "role": "admin" })),
        ("own role", &own, json!({ "role": "admin" })),
        ("same role", &own, json!({ "role": "member" })),
        (
            "own role with a profile",
            &own,
            json!({ "display_name": "Root", "role": "admin" }),
        ),
        ("own status", &own, json!({ "disabled": false })),
    ] {
        assert_eq!(forbidden(&mut h, case, path, change).await, "forbidden");
    }

    h.cookie = admin;
    let users = h.get("/users").await.expect_status(StatusCode::OK);
    let users = users["users"].as_array().unwrap();
    let shown = |id: &str| {
        let user = users.iter().find(|user| user["id"] == id).unwrap();
        [&user["display_name"], &user["role"]].map(|field| field.as_str().unwrap().to_owned())
    };
    assert_eq!(shown(alice.as_str()), ["Alice", "admin"]);
    assert_eq!(shown(&bob_id), ["Bob B.", "member"]);
    assert_eq!(shown(&carol_id), ["carol", "member"]);
}

/// The Services of Alice's Vault, one for each way an Agent can call.
struct Surfaces {
    ids: [String; 3],
    /// How many requests reached the upstream.
    reached: Arc<AtomicUsize>,
}

impl Surfaces {
    const NAMES: [&str; 3] = ["/mcp", "/proxy", "/ssh/sign"];
    const CAPABILITIES: [&str; 3] = ["tool", "GET /*", "ssh:sign"];

    async fn create(h: &mut Harness, vault: &str) -> Self {
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = reached.clone();
        let upstream = serve(axum::Router::new().fallback(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { axum::Json(rpc_result()) }
        }))
        .await;
        let egress = json!({ "allow_loopback": true });
        let mut ids = Vec::new();
        for service in [
            json!({ "slug": "mcp", "display_name": "MCP", "service_kind": "mcp_remote",
                    "upstream_url": format!("{upstream}/mcp"), "auth_mode": "none",
                    "proxy_config": egress }),
            json!({ "slug": "api", "display_name": "API", "service_kind": "http_upstream",
                    "upstream_url": upstream, "auth_mode": "none", "proxy_config": egress }),
            json!({ "slug": "bastion", "display_name": "Bastion", "service_kind": "ssh_target",
                    "upstream_url": "ssh://bastion.example.test:22", "auth_mode": "ssh_ca",
                    "generate_ssh_ca": true }),
        ] {
            ids.push(id_of(&h.create_service(vault, service).await));
        }
        let ids = ids.try_into().unwrap();
        Self { ids, reached }
    }

    /// The signed-in User grants the Agent every Service.
    async fn grant(&self, h: &mut Harness, agent: &str) {
        for (id, capability) in self.ids.iter().zip(Self::CAPABILITIES) {
            let rules = json!([{ "capability": capability, "effect": "allow" }]);
            h.grant(agent, id, rules).await;
        }
    }

    /// What each surface answers, and whether the upstream got to see any of it.
    async fn call(&self, h: &Harness, token: &str) -> ([StatusCode; 3], bool) {
        let before = self.reached.load(Ordering::SeqCst);
        let ping = rpc(1, "ping", json!({}));
        let sign = json!({ "public_key": SSH_PUBKEY, "principals": ["deploy"],
                           "ttl_seconds": 60 });
        let sign_path = format!("/api/v1/services/{}/ssh/sign", self.ids[2]);
        let statuses = [
            h.mcp("/mcp/u/alice/personal/mcp", token, ping, None).await,
            h.as_agent(Method::GET, "/proxy/u/alice/personal/api/x", token, None)
                .await,
            h.as_agent(Method::POST, &sign_path, token, Some(sign))
                .await,
        ]
        .map(|reply| reply.status);
        (statuses, self.reached.load(Ordering::SeqCst) != before)
    }
}

fn rpc_result() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "result": {} })
}

/// Bob is an `editor` of Alice's Vault. His Agent has her Grants, and Carol's Agent has his.
#[tokio::test]
async fn every_surface_refuses_the_agents_and_the_grants_of_a_disabled_user() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, _, _) = h.invite_user("carol", BOB_PASSWORD).await;
    h.add_member(&vault, &bob_id, "editor").await;
    let surfaces = Surfaces::create(&mut h, &vault).await;
    let act_as = |h: &mut Harness, user: &Cookie| std::mem::replace(&mut h.cookie, user.clone());

    let alice = act_as(&mut h, &bob);
    let (bobs_agent, bobs_token) = h.agent_with_token("bobs").await;
    act_as(&mut h, &carol);
    let (carols_agent, carols_token) = h.agent_with_token("carols").await;
    act_as(&mut h, &bob);
    surfaces.grant(&mut h, &carols_agent).await;
    act_as(&mut h, &alice);
    surfaces.grant(&mut h, &bobs_agent).await;

    for disabled in [false, true, false] {
        let change = json!({ "disabled": disabled });
        h.patch(&format!("/users/{bob_id}"), change)
            .await
            .expect_status(StatusCode::OK);
        // His Agent is not authenticated. Hers is, but has no Grant that counts: a surface may
        // say so, or that there is no such Service.
        let (bobs, reached_by_bobs) = surfaces.call(&h, &bobs_token).await;
        let (carols, reached_by_carols) = surfaces.call(&h, &carols_token).await;
        for (n, surface) in Surfaces::NAMES.into_iter().enumerate() {
            let (own, cross) = (bobs[n], carols[n]);
            if disabled {
                assert_eq!(own, StatusCode::UNAUTHORIZED, "his Agent: {surface}");
                let refused = [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&cross);
                assert!(refused, "his Grant: {surface}: {cross}");
            } else {
                assert_eq!(own, StatusCode::OK, "his Agent: {surface}");
                assert_eq!(cross, StatusCode::OK, "his Grant: {surface}");
            }
        }
        assert_eq!(reached_by_bobs, !disabled, "his Agent: upstream");
        assert_eq!(reached_by_carols, !disabled, "his Grant: upstream");
    }
}

// ---- Text limits ----

/// `é` has two bytes, so a limit on bytes would refuse half as many.
#[tokio::test]
async fn text_limits_count_characters_and_not_bytes() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let (_, bob, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let agent = h.create_agent("laptop").await;
    let mcp = id_of(&h.create_service(&vault, mcp_service("dns")).await);
    let services = json!([{ "service_id": mcp, "tool_prefix": "dns" }]);
    let bundle = json!({ "slug": "tools", "display_name": "Tools", "services": services });
    let bundle = h.post("/bundles", bundle).await;
    let bundle = id_of(&bundle.expect_status(StatusCode::CREATED)["bundle"]);

    // A Service's name has no limit to exceed.
    let name = "é".repeat(128);
    let named = json!({ "display_name": name });
    let named = h.patch(&format!("/services/{mcp}"), named).await;
    let named = named.expect_status(StatusCode::OK);
    assert_eq!(named["service"]["display_name"], name);

    let agent_path = format!("/agents/{agent}");
    let bundle_path = format!("/bundles/{bundle}");
    let named = |field: &str, text: String| {
        let mut body = json!({ "display_name": "Named", "services": services });
        body[field] = text.into();
        body
    };
    type Body<'a> = Box<dyn Fn(String) -> Value + 'a>;
    let field = |name: &'static str| -> Body { Box::new(move |text| json!({ name: text })) };
    let mut wrong = Vec::new();
    for (case, method, path, limit, body) in [
        (
            "new Agent's name",
            Method::POST,
            "/agents".to_owned(),
            128,
            Box::new(|text| named("display_name", text)) as Body,
        ),
        (
            "new Agent's description",
            Method::POST,
            "/agents".into(),
            1024,
            Box::new(|text| named("description", text)),
        ),
        (
            "Agent's name",
            Method::PATCH,
            agent_path.clone(),
            128,
            field("display_name"),
        ),
        (
            "Agent's description",
            Method::PATCH,
            agent_path.clone(),
            1024,
            field("description"),
        ),
        (
            "Agent token's label",
            Method::POST,
            format!("{agent_path}/tokens"),
            64,
            field("label"),
        ),
        (
            "new Bundle's name",
            Method::POST,
            "/bundles".into(),
            128,
            Box::new(|text| named("display_name", text)),
        ),
        (
            "new Bundle's description",
            Method::POST,
            "/bundles".into(),
            1024,
            Box::new(|text| named("description", text)),
        ),
        (
            "Bundle's name",
            Method::PATCH,
            bundle_path.clone(),
            128,
            field("display_name"),
        ),
        (
            "Bundle's description",
            Method::PATCH,
            bundle_path,
            1024,
            field("description"),
        ),
        (
            "User's name",
            Method::PATCH,
            format!("/users/{bob}"),
            128,
            field("display_name"),
        ),
    ] {
        for (length, fits) in [(limit, true), (limit + 1, false)] {
            let mut body = body("é".repeat(length));
            if method == Method::POST && !path.ends_with("/tokens") {
                body["slug"] = format!("new-{}", body.to_string().len()).into();
            }
            let reply = h.req(method.clone(), &path, Some(body)).await;
            let as_expected = if fits {
                reply.status.is_success()
            } else {
                reply.status == StatusCode::UNPROCESSABLE_ENTITY && is_validation_error(&reply)
            };
            if !as_expected {
                wrong.push(format!("{case}: {length} of {limit}: {}", reply.status));
            }
        }
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}

// ---- Origins ----

#[tokio::test]
async fn on_localhost_only_that_origin_may_set_up_mast_and_a_pasted_redirect_goes_there() {
    let public = "http://localhost:8443";
    let mut h = Harness::start_with(|config| config.public_base_url = public.into()).await;
    let setup = json!({ "username": "alice", "display_name": "Alice", "password": PASSWORD });
    let from = |h: &Harness, origin: &str| {
        let request = h.api(Method::POST, "/auth/setup");
        request.header(ORIGIN, origin).json(&setup)
    };
    for origin in [
        "http://127.0.0.1:8443",
        "https://localhost:8443",
        "http://localhost",
        "http://localhost:8444",
        "http://localhost.example.test:8443",
        "null",
    ] {
        let request = from(&h, origin);
        let refused = h.send(request).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{origin}");
        assert_eq!(refused.body["error"]["code"], "forbidden", "{origin}");
        assert!(h.cookie.is_none(), "{origin} got a session");
    }
    let request = from(&h, public);
    let created = h.send(request).await.expect_status(StatusCode::CREATED);
    let vault = id_of(&created["default_vault"]);

    let mut service = mcp_service("mcp");
    service["auth_mode"] = json!("oauth21");
    service["oauth_client"] = json!({
        "client_id": "client-alpha",
        "authorize_url": "https://auth.example.test/authorize",
        "token_url": "https://auth.example.test/token",
    });
    let service = id_of(&h.create_service(&vault, service).await);
    let start = format!("/services/{service}/oauth/start");
    let callback = format!("{public}/oauth/callback");
    let body = json!({ "callback_mode": "paste_redirect", "custom_redirect_uri": callback });
    let started = h.post(&start, body).await.expect_status(StatusCode::OK);
    assert_eq!(started["redirect_uri"], callback);
}
