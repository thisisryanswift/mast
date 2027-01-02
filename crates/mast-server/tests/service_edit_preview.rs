//! `POST /services/:id/edit-preview`: it says what the same `PATCH` then does, refuses what
//! that would refuse, and changes nothing.

use std::sync::Arc;

use mast_core::*;
use mast_store::{ApprovalRepo, CredentialRepo, GrantRepo, OAuthFlowRepo, ServiceRepo};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Notify;

mod common;
use common::{Cookie, Harness, Reply, id_of};

const SECRET: &str = "client-secret-never-returned";
const AUTHORIZE: &str = "https://auth.example.test/authorize";
const TOKEN: &str = "https://auth.example.test/token";

/// A static OAuth client with `changes` applied to it.
fn client(changes: Value) -> Value {
    let mut client = json!({
        "client_id": "cid", "client_secret": SECRET, "scopes": ["read"],
        "authorize_url": AUTHORIZE, "token_url": TOKEN,
    });
    for (name, value) in changes.as_object().unwrap() {
        client[name] = value.clone();
    }
    client
}

fn login() -> Value {
    json!({ "username": "user", "password": "bound-password" })
}

/// What a Service is created with. All of them reach `api.example.test` only.
fn service(slug: &str, kind: &str) -> Value {
    let mut service = json!({
        "slug": slug, "display_name": "API", "service_kind": "http_upstream",
        "upstream_url": "https://api.example.test/v1",
    });
    let more = match kind {
        "http_static" => json!({
            "auth_mode": "static_header",
            "static_secret": { "header_name": "X-Api-Key", "value": "bound-secret" },
        }),
        "http_open" => json!({ "auth_mode": "none" }),
        "http_oauth" => json!({ "auth_mode": "oauth21", "oauth_client": client(json!({})) }),
        "mixed_oauth" => json!({
            "auth_mode": "oauth21", "oauth_client": client(json!({})), "generic_login": login(),
        }),
        "http_login" => json!({ "auth_mode": "oauth21", "generic_login": login() }),
        "mcp_oauth" => json!({
            "service_kind": "mcp_remote", "auth_mode": "oauth21",
            "oauth_client": client(json!({})),
        }),
        other => panic!("{other}"),
    };
    for (name, value) in more.as_object().unwrap() {
        service[name] = value.clone();
    }
    service
}

/// Creates a Service that has everything an edit can cost it: tokens if it uses OAuth, a
/// pending OAuth flow, a tool catalog, three live Approval Requests and an expired one, and two
/// usable Leases, an expired one and one that is used up.
async fn seeded(h: &mut Harness, vault_id: &str, slug: &str, kind: &str) -> String {
    let created = h.create_service(vault_id, service(slug, kind)).await;
    let id = id_of(&created);
    let agent = h.create_agent(slug).await;
    let grant = h.grant(&agent, &id, json!([])).await;
    let store = h.state.store.clone();
    let grant_id = GrantId::from(id_of(&grant).as_str());
    let grant = store.get_grant_by_id(&grant_id).await.unwrap().unwrap();
    let stored = stored_service(h, &id).await;
    let now = now_ms();

    if kind.ends_with("oauth") {
        let guard = h.state.credentials.lock(&stored.id).await;
        let tokens = json!({ "access_token": "bound-token" });
        let slot = CredentialKind::Oauth21Tokens;
        h.state
            .credentials
            .store(&guard, &stored, slot, &tokens, None, now)
            .await
            .unwrap();
    }
    let flow = OAuthPendingFlow {
        state: format!("flow-{slug}"),
        service_id: stored.id.clone(),
        initiated_by_user: grant.granted_by_user_id.clone(),
        pkce_verifier_enc: vec![1],
        redirect_uri: "https://mast.example.test/oauth/callback".into(),
        issuer: None,
        token_endpoint: TOKEN.into(),
        client_id: "cid".into(),
        client_secret_enc: None,
        expires_at: now + 600_000,
        created_at: now,
    };
    store.create_oauth_flow(&flow).await.unwrap();
    let tools = r#"[{"name":"get_thing","description":null}]"#;
    store
        .update_service_discovered_tools(&stored, Some(tools), now)
        .await
        .unwrap();
    let url = stored.upstream_url.as_deref();
    for (n, (expires_at, remaining_uses)) in [
        (now + 600_000, None),
        (now + 600_000, Some(1)),
        (now - 1, None),
        (now + 600_000, Some(0)),
    ]
    .into_iter()
    .enumerate()
    {
        let request = ApprovalRequest {
            id: ApprovalRequestId::new(),
            grant_id: grant.id.clone(),
            agent_id: grant.agent_id.clone(),
            service_id: stored.id.clone(),
            approver_user_id: grant.granted_by_user_id.clone(),
            capability: "get_thing".into(),
            call_hash: vec![n as u8; 64],
            sanitized_args_json: "{}".into(),
            full_args_enc: None,
            approval_mode: ApprovalMode::Any,
            approval_proof_enc: None,
            status: ApprovalStatus::Pending,
            decision_scope: None,
            decided_by_user_id: None,
            decided_at: None,
            consumed_at: None,
            expires_at,
            created_at: now,
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
        };
        store.create_approval_request(&request, url).await.unwrap();
        let lease = EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: request.id,
            grant_id: grant.id.clone(),
            capability: "get_thing".into(),
            call_hash: None,
            remaining_uses,
            expires_at,
            revoked_at: None,
            created_at: now,
        };
        store.create_lease(&lease, url).await.unwrap();
    }
    id
}

async fn stored_service(h: &Harness, id: &str) -> Service {
    let found = h.state.store.get_service_by_id(&ServiceId::from(id)).await;
    found.unwrap().unwrap()
}

/// Everything an edit can touch, read back without the preview.
#[derive(PartialEq)]
struct Observed {
    service: Value,
    updated_at: i64,
    credentials: Vec<(CredentialKind, Vec<u8>)>,
    flow: bool,
    pending_approvals: usize,
    active_leases: usize,
    audit: String,
}

impl Observed {
    async fn of(h: &mut Harness, id: &str, slug: &str) -> Self {
        let store = h.state.store.clone();
        let stored = stored_service(h, id).await;
        let filter = mast_store::GrantListFilter {
            service_id: Some(stored.id.clone()),
            ..Default::default()
        };
        let me = h.get("/auth/me").await.expect_status(StatusCode::OK);
        let me = UserId::from(id_of(&me["user"]).as_str());
        let grants = store.list_grants_for_user(&me, &filter).await.unwrap();
        let mut active_leases = 0;
        for grant in &grants {
            let leases = store.list_active_leases(&grant.id, "get_thing", now_ms());
            active_leases += leases.await.unwrap().len();
        }
        let pending = h.get("/approvals?status=pending").await;
        let pending = pending.expect_status(StatusCode::OK);
        let pending = pending["approvals"].as_array().unwrap().iter();
        let credentials = store.list_credentials_for_service(&stored.id).await;
        let service = h.get(&format!("/services/{id}")).await;
        Self {
            service: service.expect_status(StatusCode::OK),
            updated_at: stored.updated_at,
            credentials: credentials
                .unwrap()
                .into_iter()
                .map(|c| (c.credential_kind, c.ciphertext))
                .collect(),
            flow: {
                let flow = store.get_oauth_flow(&format!("flow-{slug}")).await;
                flow.unwrap().is_some()
            },
            pending_approvals: pending.filter(|a| a["service_slug"] == slug).count(),
            active_leases,
            audit: h.audit_text().await,
        }
    }

    fn has(&self, kind: CredentialKind) -> bool {
        self.credentials.iter().any(|(k, _)| *k == kind)
    }

    fn client_secret(&self) -> bool {
        self.service["service"]["oauth_client"]["has_client_secret"] == true
    }

    fn tools(&self) -> usize {
        let tools = self.service["service"]["discovered_tools"].as_array();
        tools.unwrap().len()
    }

    /// What was lost on the way to `after`, in the words of the preview.
    fn cost(&self, after: &Self) -> Value {
        let client = CredentialKind::Oauth21Client;
        let kinds = self.credentials.iter().map(|(kind, _)| *kind);
        let mut lost: Vec<_> = kinds
            .filter(|k| !after.has(*k))
            .map(|k| k.as_str())
            .collect();
        lost.sort_unstable();
        json!({
            "credentials_invalidated": !lost.is_empty(),
            "invalidated_credential_kinds": lost,
            "oauth_client_cleared": self.has(client) && !after.has(client),
            "oauth_client_secret_cleared":
                self.client_secret() && after.has(client) && !after.client_secret(),
            "oauth_flows_cleared": self.flow && !after.flow,
            "discovered_tools_cleared": self.tools() > 0 && after.tools() == 0,
            "active_leases_revoked": self.active_leases - after.active_leases,
            "pending_approvals_expired": self.pending_approvals - after.pending_approvals,
        })
    }
}

async fn preview(h: &mut Harness, id: &str, edit: &Value) -> Reply {
    let path = format!("/services/{id}/edit-preview");
    h.post(&path, edit.clone()).await
}

/// The contract's response, but for `service_revision`.
fn impact(hosts: bool, kinds: &[&str], client: bool, reset: bool, ends: bool) -> Value {
    json!({
        "hosts_widened": hosts,
        "credentials_invalidated": !kinds.is_empty(),
        "invalidated_credential_kinds": kinds,
        "oauth_client_cleared": client,
        "oauth_client_secret_cleared": false,
        "oauth_flows_cleared": reset,
        "discovered_tools_cleared": reset,
        "active_leases_revoked": if ends { 2 } else { 0 },
        "pending_approvals_expired": if ends { 3 } else { 0 },
    })
}

#[tokio::test]
async fn a_preview_changes_nothing_and_says_what_the_patch_then_does() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let hosts = |hosts: Value| json!({ "proxy_config": { "allowed_hosts": hosts } });
    let nothing = impact(false, &[], false, false, false);
    let (tokens, client_kind) = ("oauth21_tokens", "oauth21_client");
    let without_secret = |mut impact: Value| {
        impact["oauth_client_secret_cleared"] = true.into();
        impact
    };
    // An enrollment is bound to the list of hosts, not to what the list means.
    let mut only_flows = nothing.clone();
    only_flows["oauth_flows_cleared"] = true.into();
    let public = client(json!({ "client_secret": null }));

    for (n, (what, kind, edit, expected)) in [
        ("no change", "http_oauth", json!({}), nothing.clone()),
        (
            "settings that bind nothing",
            "http_static",
            json!({ "display_name": "New", "enabled": false, "audit_redaction_mode": "keys_only",
                    "proxy_config": { "path_prefix": "/v1", "header_prefix": "Token " } }),
            nothing.clone(),
        ),
        (
            "a transport",
            "mcp_oauth",
            json!({ "mcp_transport": "legacy_sse" }),
            nothing.clone(),
        ),
        (
            "the same URL",
            "http_static",
            json!({ "upstream_url": " https://API.example.test/v1 " }),
            nothing.clone(),
        ),
        (
            "the implied host spelled out",
            "http_static",
            hosts(json!(["API.example.test"])),
            only_flows,
        ),
        (
            "one more host",
            "http_static",
            hosts(json!(["api.example.test", "*.example.test"])),
            impact(true, &["static_secret"], false, true, true),
        ),
        (
            "one more host, keeping the OAuth client",
            "http_oauth",
            hosts(json!(["api.example.test", "other.example.test"])),
            impact(true, &[tokens], false, true, true),
        ),
        (
            "one more host without any Credential to lose",
            "http_open",
            hosts(json!(["other.example.test"])),
            impact(true, &[], false, true, true),
        ),
        (
            "another path on the same host",
            "http_oauth",
            json!({ "upstream_url": "https://api.example.test/v2" }),
            impact(false, &[client_kind, tokens], true, true, true),
        ),
        (
            "another host",
            "mcp_oauth",
            json!({ "upstream_url": "https://mcp.example.test/v1" }),
            impact(true, &[client_kind, tokens], true, true, true),
        ),
        (
            "another host for a static secret",
            "http_static",
            json!({ "upstream_url": "https://new.example.test/" }),
            impact(true, &["static_secret"], false, true, true),
        ),
        (
            "a changed OAuth client",
            "http_oauth",
            json!({ "oauth_client": client(json!({ "client_id": "other" })) }),
            impact(false, &[tokens], false, true, false),
        ),
        (
            "the stored client secret kept",
            "mcp_oauth",
            json!({ "oauth_client": client(json!({
                "client_secret": null, "preserve_client_secret": true, "scopes": ["write"],
            })) }),
            impact(false, &[tokens], false, true, false),
        ),
        (
            "another host along with its OAuth client",
            "http_oauth",
            json!({ "upstream_url": "https://new.example.test/",
                    "oauth_client": client(json!({ "client_id": "other" })) }),
            impact(true, &[tokens], false, true, true),
        ),
        (
            "a client without its secret",
            "http_oauth",
            json!({ "oauth_client": public }),
            without_secret(impact(false, &[tokens], false, true, false)),
        ),
        (
            "another host and a client without a secret",
            "mcp_oauth",
            json!({ "upstream_url": "https://new.example.test/", "oauth_client": public }),
            without_secret(impact(true, &[tokens], false, true, true)),
        ),
        (
            "another host for every kind of Credential",
            "mixed_oauth",
            json!({ "upstream_url": "https://new.example.test/" }),
            impact(
                true,
                &["generic_login", client_kind, tokens],
                true,
                true,
                true,
            ),
        ),
        (
            "one more host for all but the OAuth client",
            "mixed_oauth",
            hosts(json!(["api.example.test", "other.example.test"])),
            impact(true, &["generic_login", tokens], false, true, true),
        ),
        (
            "one more host for an OAuth Service with nothing but a login",
            "http_login",
            hosts(json!(["api.example.test", "other.example.test"])),
            impact(true, &["generic_login"], false, true, true),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let slug = format!("s{n}");
        let id = seeded(&mut h, &vault_id, &slug, kind).await;
        let before = Observed::of(&mut h, &id, &slug).await;
        assert_eq!((before.pending_approvals, before.active_leases), (3, 2));

        let mut previewed = preview(&mut h, &id, &edit).await;
        assert_eq!(
            previewed.status,
            StatusCode::OK,
            "{what}: {}",
            previewed.body
        );
        assert!(!previewed.body.to_string().contains(SECRET), "{what}");
        let revision = previewed.body.as_object_mut().unwrap();
        let revision = revision.remove("service_revision").unwrap();
        assert_eq!(revision, before.service["service"]["service_revision"]);
        assert_eq!(previewed.body, expected, "{what}");
        let after_preview = Observed::of(&mut h, &id, &slug).await;
        assert!(
            before == after_preview,
            "{what}: the preview changed something"
        );

        let mut reviewed = edit.clone();
        reviewed["expected_service_revision"] = revision;
        let patched = h.patch(&format!("/services/{id}"), reviewed).await;
        assert_eq!(patched.status, StatusCode::OK, "{what}: {}", patched.body);
        let after = Observed::of(&mut h, &id, &slug).await;
        assert!(after.audit != before.audit, "{what}: PATCH is audited");
        let mut told = previewed.body;
        told.as_object_mut().unwrap().remove("hosts_widened");
        assert_eq!(told, before.cost(&after), "{what}");
    }
}

#[tokio::test]
async fn narrowing_the_hosts_costs_nothing_and_going_back_to_the_implied_one_does() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let mut listed = service("listed", "http_static");
    listed["proxy_config"] = json!({ "allowed_hosts": ["a.example.test", "b.example.test"] });
    let id = id_of(&h.create_service(&vault_id, listed).await);
    for (hosts, widened) in [
        (json!(["b.example.test"]), false),
        (json!(["B.example.test", "a.example.test"]), false),
        (json!([]), true),
    ] {
        let edit = json!({ "proxy_config": { "allowed_hosts": hosts } });
        let told = preview(&mut h, &id, &edit).await;
        let told = told.expect_status(StatusCode::OK);
        assert_eq!(told["hosts_widened"], widened, "{hosts}");
        assert_eq!(told["credentials_invalidated"], widened, "{hosts}");
    }
}

/// The reverse proxy sends to the upstream's host whether or not it is listed.
#[tokio::test]
async fn a_new_upstream_host_is_reported_under_an_unchanged_list_of_hosts() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    for (n, (listed, url, widened)) in [
        (
            json!(["api.example.test"]),
            "https://new.example.test/",
            true,
        ),
        (
            json!(["api.example.test"]),
            "https://api.example.test/v2",
            false,
        ),
        (json!(["*.example.test"]), "https://new.example.test/", true),
        // Until now, CONNECT requests for the listed host went to the unlisted upstream.
        (
            json!(["new.example.test"]),
            "https://new.example.test/",
            true,
        ),
        (
            json!(["api.example.test", "new.example.test"]),
            "https://new.example.test/",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut open = service(&format!("s{n}"), "http_open");
        open["proxy_config"] = json!({ "allowed_hosts": listed });
        let id = id_of(&h.create_service(&vault_id, open).await);
        let told = preview(&mut h, &id, &json!({ "upstream_url": url })).await;
        let mut told = told.expect_status(StatusCode::OK);
        told.as_object_mut().unwrap().remove("service_revision");
        let expected = impact(widened, &[], false, false, false);
        assert_eq!(told, expected, "{listed} {url}");
    }
}

#[tokio::test]
async fn losing_nothing_but_the_client_secret_is_reported() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let id = id_of(
        &h.create_service(&vault_id, service("api", "http_oauth"))
            .await,
    );
    let mut withheld = client(json!({ "client_id": "other", "client_secret_withheld": true }));
    withheld.as_object_mut().unwrap().remove("client_secret");
    let public = client(json!({ "client_secret": null, "client_id": "other" }));
    let kept = client(json!({ "client_secret": null, "preserve_client_secret": true }));
    // The last one finds the public client that the third one saves.
    for (oauth_client, cleared, saved_with_secret) in [
        (withheld, false, None),
        (kept, false, Some(true)),
        (public.clone(), true, Some(false)),
        (public, false, Some(false)),
    ] {
        let edit = json!({ "oauth_client": oauth_client });
        let told = preview(&mut h, &id, &edit).await;
        let mut told = told.expect_status(StatusCode::OK);
        told.as_object_mut().unwrap().remove("service_revision");
        let mut expected = impact(false, &[], false, false, false);
        expected["oauth_client_secret_cleared"] = cleared.into();
        assert_eq!(told, expected);
        if let Some(with_secret) = saved_with_secret {
            let saved = h.patch(&format!("/services/{id}"), edit).await;
            let saved = saved.expect_status(StatusCode::OK);
            let has_secret = &saved["service"]["oauth_client"]["has_client_secret"];
            assert_eq!(has_secret, with_secret);
        }
    }
}

/// Sends `edit` to both endpoints and asserts the same refusal.
async fn both_refuse(h: &mut Harness, id: &str, edit: &Value, status: StatusCode) -> Value {
    let previewed = preview(h, id, edit).await;
    let patched = h.patch(&format!("/services/{id}"), edit.clone()).await;
    assert_eq!(previewed.status, status, "{edit}: {}", previewed.body);
    assert_eq!(patched.status, status, "{edit}: {}", patched.body);
    assert_eq!(previewed.body, patched.body, "{edit}");
    assert!(!previewed.body.to_string().contains(SECRET), "{edit}");
    previewed.body["error"].clone()
}

#[tokio::test]
async fn a_preview_refuses_every_edit_the_patch_refuses() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let id = seeded(&mut h, &vault_id, "oauth", "http_oauth").await;
    let mcp = seeded(&mut h, &vault_id, "mcp", "mcp_oauth").await;
    let plain = seeded(&mut h, &vault_id, "plain", "http_static").await;
    let before = Observed::of(&mut h, &id, "oauth").await;
    let with_client = |changes: Value| json!({ "oauth_client": client(changes) });
    for (service, edit) in [
        (&id, json!({ "display_name": " " })),
        // Discovery refuses a fragment before it contacts anything.
        (
            &id,
            json!({ "upstream_url": "https://api.example.test/#part",
                    "oauth_client": { "client_id": "other" } }),
        ),
        (&id, json!({ "display_name": 7 })),
        (&id, json!({ "upstream_url": "not a url" })),
        (&id, json!({ "upstream_url": "http://api.example.test" })),
        (
            &id,
            json!({ "upstream_url": "https://user:pw@api.example.test" }),
        ),
        (&id, json!({ "mcp_transport": "carrier_pigeon" })),
        (&id, json!({ "audit_redaction_mode": "none" })),
        (&id, json!({ "proxy_config": { "allowed_hosts": ["*"] } })),
        (
            &id,
            json!({ "proxy_config": { "allowed_cidrs": ["nonsense"] } }),
        ),
        (&id, json!({ "proxy_config": { "path_prefix": "/../x" } })),
        (&id, json!({ "proxy_config": { "unknown": true } })),
        (
            &mcp,
            json!({ "proxy_config": { "allowed_hosts": ["a.example.test"] } }),
        ),
        (&plain, with_client(json!({}))),
        (&id, with_client(json!({ "client_id": " " }))),
        (&id, with_client(json!({ "scopes": [""] }))),
        (&id, with_client(json!({ "token_auth_method": "other" }))),
        (
            &id,
            with_client(json!({ "token_url": "ftp://auth.example.test" })),
        ),
        (
            &id,
            with_client(json!({ "client_secret": "", "token_auth_method": "basic" })),
        ),
        (
            &id,
            with_client(
                json!({ "client_secret": null, "preserve_client_secret": true,
                                "client_id": "other" }),
            ),
        ),
        (
            &id,
            with_client(
                json!({ "client_secret": null, "preserve_client_secret": true,
                                "token_url": "https://other.example.test/token" }),
            ),
        ),
    ] {
        let error = both_refuse(&mut h, service, &edit, StatusCode::UNPROCESSABLE_ENTITY).await;
        assert_eq!(error["code"], "validation_error", "{edit}");
    }
    let stale = json!({ "display_name": "New", "expected_service_revision": "stale" });
    let error = both_refuse(&mut h, &id, &stale, StatusCode::CONFLICT).await;
    assert_eq!(error["code"], "conflict");
    let after = Observed::of(&mut h, &id, "oauth").await;
    assert!(before == after, "a refused edit changed something");
}

#[tokio::test]
async fn a_preview_is_for_those_who_may_edit() {
    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let vault = h
        .create_vault(
            json!({ "slug": "shared", "display_name": "Shared", "lock_policy": "auto_unlock" }),
        )
        .await;
    let vault_id = id_of(&vault);
    let id = id_of(
        &h.create_service(&vault_id, service("api", "http_static"))
            .await,
    );
    let mut private = service("private", "http_oauth");
    private["proxy_config"] = json!({ "allowed_cidrs": ["198.51.100.0/24"] });
    let private = id_of(&h.create_service(&vault_id, private).await);
    let other = id_of(
        &h.create_service(&personal, service("other", "http_static"))
            .await,
    );

    let mut cookies: Vec<Cookie> = Vec::new();
    for (name, role) in [
        ("ed", Some("editor")),
        ("mem", Some("member")),
        ("out", None),
    ] {
        let (cookie, user_id, _) = h.invite_user(name, common::PASSWORD).await;
        if let Some(role) = role {
            h.add_member(&vault_id, &user_id, role).await;
        }
        cookies.push(cookie);
    }
    let admin = h.cookie.clone();
    let [editor, member, outsider] = cookies.try_into().ok().unwrap();
    let rename = json!({ "display_name": "New" });
    let moved = json!({ "upstream_url": "https://new.example.test/" });

    // Requests that say nothing about the Service, not even whether it exists.
    for (cookie, id, status) in [
        (None, &id, StatusCode::UNAUTHORIZED),
        (member, &id, StatusCode::FORBIDDEN),
        (outsider.clone(), &id, StatusCode::NOT_FOUND),
        (outsider, &"missing".to_owned(), StatusCode::NOT_FOUND),
        (editor.clone(), &other, StatusCode::NOT_FOUND),
    ] {
        h.cookie = cookie;
        both_refuse(&mut h, id, &rename, status).await;
    }

    // Only an Admin opens private or loopback addresses, or moves what may reach them.
    h.cookie = editor;
    for (id, edit) in [
        (
            &id,
            json!({ "proxy_config": { "allowed_cidrs": ["198.51.100.0/24"] } }),
        ),
        (&id, json!({ "proxy_config": { "allow_loopback": true } })),
        (&id, json!({ "upstream_url": "http://127.0.0.1:9" })),
        (&private, moved.clone()),
        (
            &private,
            json!({ "oauth_client": client(json!({ "token_url": "https://new.example.test/" })) }),
        ),
    ] {
        both_refuse(&mut h, id, &edit, StatusCode::FORBIDDEN).await;
    }
    for id in [&id, &private] {
        let allowed = preview(&mut h, id, &rename).await;
        assert_eq!(allowed.status, StatusCode::OK);
    }

    h.cookie = admin;
    assert_eq!(
        preview(&mut h, &private, &moved).await.status,
        StatusCode::OK
    );
    let path = format!("/api/v1/services/{id}/edit-preview");
    let forged = h.browser(Method::POST, &path).json(&moved);
    assert_eq!(h.send(forged).await.status, StatusCode::FORBIDDEN);
}

/// Looking is not acting: only saving needs a recent step-up.
#[tokio::test]
async fn a_preview_needs_no_step_up() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let id = id_of(
        &h.create_service(&vault_id, service("api", "http_static"))
            .await,
    );
    h.set_step_up_age(24 * 3_600_000).await;
    let edit = json!({ "upstream_url": "https://new.example.test/" });
    let told = preview(&mut h, &id, &edit)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(told["credentials_invalidated"], true);
    let refused = h.patch(&format!("/services/{id}"), edit).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["error"]["code"], "step_up_required");
}

#[tokio::test]
async fn a_locked_vault_refuses_only_what_needs_its_key() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let vault = h
        .create_vault(json!({ "slug": "ram", "display_name": "RAM", "lock_policy": "ram_locked" }))
        .await;
    let vault_id = id_of(&vault);
    let id = id_of(
        &h.create_service(&vault_id, service("api", "http_oauth"))
            .await,
    );
    let locked = h.post(&format!("/vaults/{vault_id}/lock"), json!({})).await;
    assert_eq!(locked.status, StatusCode::OK);

    let edit = json!({ "oauth_client": client(json!({ "client_id": "other" })) });
    both_refuse(&mut h, &id, &edit, StatusCode::LOCKED).await;
    let moved = json!({ "upstream_url": "https://new.example.test/" });
    let told = preview(&mut h, &id, &moved)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(told["oauth_client_cleared"], true);
}

/// A client can leave the secret out of a preview by saying that the `PATCH` will have one.
#[tokio::test]
async fn a_withheld_client_secret_is_for_previews_only() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let id = seeded(&mut h, &vault_id, "api", "http_oauth").await;
    let mut replacement = client(json!({
        "client_id": "other", "token_auth_method": "basic", "client_secret_withheld": true,
    }));
    replacement.as_object_mut().unwrap().remove("client_secret");
    let edit = json!({ "oauth_client": replacement });
    let told = preview(&mut h, &id, &edit)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(told["credentials_invalidated"], true);

    // Together with a secret, even an empty one or `null`, it contradicts itself.
    let [both, empty, null] = [SECRET.into(), "".into(), Value::Null].map(|secret: Value| {
        let mut both = edit.clone();
        both["oauth_client"]["client_secret"] = secret;
        both
    });
    for contradiction in [&both, &empty, &null] {
        let refused = preview(&mut h, &id, contradiction).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!refused.body.to_string().contains(SECRET));
    }

    let before = Observed::of(&mut h, &id, "api").await;
    // To save, it must not be there at all.
    let [no, unset] = [false.into(), Value::Null].map(|withheld: Value| {
        let mut edit = json!({ "oauth_client": client(json!({})) });
        edit["oauth_client"]["client_secret_withheld"] = withheld;
        edit
    });
    for edit in [&no, &unset] {
        let told = preview(&mut h, &id, edit).await;
        assert_eq!(told.status, StatusCode::OK, "{}", told.body);
    }
    for edit in [edit, both, empty, null, no, unset] {
        let mut created = service("new", "http_oauth");
        created["oauth_client"] = edit["oauth_client"].clone();
        let patched = h.patch(&format!("/services/{id}"), edit).await;
        let created = h
            .post(&format!("/vaults/{vault_id}/services"), created)
            .await;
        for refused in [patched, created] {
            assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
            let message = refused.body["error"]["message"].as_str().unwrap();
            assert!(message.contains("only for previews"), "{message}");
        }
    }
    assert!(before == Observed::of(&mut h, &id, "api").await);
    let listed = h.get(&format!("/vaults/{vault_id}/services")).await;
    assert_eq!(listed.body["services"].as_array().unwrap().len(), 1);
}

/// Endpoints left out of an OAuth client are discovered when it is saved, not before.
#[tokio::test]
async fn a_preview_contacts_no_upstream() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut local = service("local", "mcp_oauth");
    local["upstream_url"] = format!("http://{}/mcp", upstream.local_addr().unwrap()).into();
    let id = id_of(&h.create_service(&vault_id, local).await);
    let edit = json!({ "oauth_client": { "client_id": "other" } });
    let told = preview(&mut h, &id, &edit)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(told["oauth_client_cleared"], false);
    let contacted = upstream.accept().unwrap_err();
    assert_eq!(contacted.kind(), std::io::ErrorKind::WouldBlock);
}

/// An OAuth upstream that holds its first discovery request until it is released.
struct SlowDiscovery {
    base: String,
    asked: Arc<Notify>,
    release: Arc<Notify>,
}

impl SlowDiscovery {
    async fn start() -> Self {
        let (asked, release) = <(Arc<Notify>, Arc<Notify>)>::default();
        let listener = common::upstreams::loopback().await;
        let base = format!("http://{}", listener.local_addr().unwrap());
        let up = Self {
            base: base.clone(),
            asked: Arc::clone(&asked),
            release: Arc::clone(&release),
        };
        let app = axum::Router::new().fallback(move |uri: http::Uri| {
            let (base, asked, release) = (base.clone(), asked.clone(), release.clone());
            async move {
                axum::Json(if uri.path().contains("oauth-protected-resource") {
                    asked.notify_one();
                    release.notified().await;
                    json!({ "resource": format!("{base}/mcp"), "authorization_servers": [base] })
                } else {
                    json!({
                        "issuer": base,
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "code_challenge_methods_supported": ["S256"],
                    })
                })
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        up
    }
}

/// Changes made while an edit waits for discovery. The checks before it were passed.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    Nothing,
    CatalogSync,
    LeftVault,
    BecameMember,
    LostAdmin,
    Disabled,
}

#[tokio::test]
async fn an_edit_is_checked_again_after_slow_discovery() {
    use mast_store::{UserChange, UserTestSupport, VaultMemberRepo};
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let vault = json!({ "slug": "shared", "display_name": "Shared", "lock_policy": "auto_unlock" });
    let vault_id = id_of(&h.create_vault(vault).await);
    let up = SlowDiscovery::start().await;
    for (n, (meanwhile, status)) in [
        (Meanwhile::Nothing, StatusCode::OK),
        (Meanwhile::CatalogSync, StatusCode::CONFLICT),
        (Meanwhile::LeftVault, StatusCode::FORBIDDEN),
        (Meanwhile::BecameMember, StatusCode::FORBIDDEN),
        (Meanwhile::LostAdmin, StatusCode::FORBIDDEN),
        (Meanwhile::Disabled, StatusCode::FORBIDDEN),
    ]
    .into_iter()
    .enumerate()
    {
        let slug = format!("s{n}");
        let mut local = service(&slug, "mcp_oauth");
        local["upstream_url"] = format!("{}/mcp", up.base).into();
        let id = id_of(&h.create_service(&vault_id, local).await);
        // Loopback discovery takes an Admin.
        let name = format!("editor{n}");
        let (cookie, user_id, _) = h.invite_user(&name, common::PASSWORD).await;
        h.add_member(&vault_id, &user_id, "editor").await;
        let store = h.state.store.clone();
        let (user, vault) = (
            UserId::from(user_id.as_str()),
            VaultId::from(vault_id.as_str()),
        );
        let change = store.hold_user_change(&user, UserChange::Role(UserRole::Admin));
        change.await.unwrap().commit().await.unwrap();

        let before = Observed::of(&mut h, &id, &slug).await;
        let edit = json!({
            "display_name": "Edited", "oauth_client": { "client_id": "other" },
            "expected_service_revision": before.service["service"]["service_revision"],
        });
        let admin = std::mem::replace(&mut h.cookie, cookie);
        let request = h.api(Method::PATCH, &format!("/services/{id}")).json(&edit);
        h.cookie = admin;
        let pending = common::spawn(request);
        up.asked.notified().await;
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::CatalogSync => {
                let stored = stored_service(&h, &id).await;
                let tools = r#"[{"name":"new_tool","description":null}]"#;
                let synced = store.update_service_discovered_tools(&stored, Some(tools), now_ms());
                synced.await.unwrap();
            }
            Meanwhile::LeftVault => {
                assert!(store.remove_vault_member(&vault, &user).await.is_ok());
            }
            Meanwhile::BecameMember => {
                let path = format!("/vaults/{vault_id}/members/{user_id}");
                let demoted = h.patch(&path, json!({ "role": "member" })).await;
                assert_eq!(demoted.status, StatusCode::OK);
            }
            Meanwhile::LostAdmin | Meanwhile::Disabled => {
                let change = match meanwhile {
                    Meanwhile::Disabled => UserChange::Disabled,
                    _ => UserChange::Role(UserRole::Member),
                };
                let change = store.hold_user_change(&user, change).await.unwrap();
                change.commit().await.unwrap();
            }
        }
        let interrupted = Observed::of(&mut h, &id, &slug).await;
        up.release.notify_one();
        let reply = pending.await.unwrap();
        assert_eq!(reply.status, status, "{meanwhile:?}: {}", reply.body);
        let after = Observed::of(&mut h, &id, &slug).await;
        if status == StatusCode::OK {
            assert_eq!(after.service["service"]["display_name"], "Edited");
        } else {
            // Neither the Service nor its Credentials, and no Audit Event says otherwise.
            assert!(interrupted == after, "{meanwhile:?}: the edit was saved");
        }
    }
}

/// A preview is about the state it read, even if the Service moves before it answers: the old
/// revision with everything that was bound to it, never with what the move left behind.
#[tokio::test]
async fn a_preview_overtaken_by_a_move_still_describes_one_state() {
    use mast_server::{auth::AuthUser, service_edit};
    let mut h = Harness::start().await;
    let (user_id, vault_id) = h.setup_admin().await;
    let id = seeded(&mut h, &vault_id, "api", "http_oauth").await;
    let auth = AuthUser {
        user: {
            use mast_store::UserRepo;
            let user = h.state.store.get_user_by_id(&user_id).await;
            user.unwrap().unwrap()
        },
        session: h.session(h.cookie.as_deref().unwrap()).await,
    };
    // Needs the bindings and the stored client's secret.
    let edit = json!({ "upstream_url": "https://new.example.test/",
                       "oauth_client": client(json!({ "client_secret": null })) });
    let expected = preview(&mut h, &id, &edit)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(expected["oauth_client_secret_cleared"], true);
    assert_eq!(expected["active_leases_revoked"], 2);

    let snapshot = service_edit::snapshot(&h.state, &ServiceId::from(id.as_str())).await;
    let moved = json!({ "upstream_url": "https://elsewhere.example.test/" });
    let moved = h.patch(&format!("/services/{id}"), moved).await;
    let moved = moved.expect_status(StatusCode::OK);
    let body = serde_json::from_value(edit.clone()).unwrap();
    let plan = service_edit::plan(&h.state, &auth, snapshot.unwrap(), body).unwrap();
    let told = serde_json::to_value(plan.impact(&h.state).unwrap()).unwrap();
    assert_eq!(told, expected);
    assert_ne!(
        told["service_revision"],
        moved["service"]["service_revision"]
    );

    let now = preview(&mut h, &id, &edit)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(
        now["service_revision"],
        moved["service"]["service_revision"]
    );
    assert_eq!(now["credentials_invalidated"], false);
    assert_eq!(now["active_leases_revoked"], 0);
}

/// What the preview says about an enrollment under way is what then happens to it at the OAuth
/// callback.
#[tokio::test]
async fn an_enrollment_survives_exactly_the_edits_that_do_not_clear_it() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    // Only its token endpoint is ever asked: everything else is configured.
    let provider = axum::Router::new().fallback(|| async {
        axum::Json(json!({
            "access_token": "enrolled-token", "token_type": "Bearer", "expires_in": 3600,
        }))
    });
    let provider = common::upstreams::serve(provider).await;
    let two = json!(["127.0.0.1", "api.example.test"]);
    for (n, (hosts, edited, cleared)) in [
        (two.clone(), json!(["127.0.0.1"]), true),
        (json!([]), json!(["127.0.0.1"]), true),
        (two.clone(), json!(["api.example.test", "127.0.0.1"]), false),
        (
            two.clone(),
            json!(["API.example.test", "127.0.0.1", "127.0.0.1"]),
            false,
        ),
        (two.clone(), two, false),
    ]
    .into_iter()
    .enumerate()
    {
        let slug = format!("s{n}");
        let service = json!({
            "slug": slug, "display_name": "API", "service_kind": "http_upstream",
            "auth_mode": "oauth21", "upstream_url": format!("{provider}/v1"),
            "proxy_config": { "allowed_hosts": hosts },
            "oauth_client": {
                "client_id": "cid", "authorize_url": format!("{provider}/authorize"),
                "token_url": format!("{provider}/token"),
            },
        });
        let id = id_of(&h.create_service(&vault_id, service).await);
        let enroll = json!({ "callback_mode": "server_callback" });
        let start = format!("/services/{id}/oauth/start");
        let started = h.post(&start, enroll.clone()).await;
        let started = started.expect_status(StatusCode::OK);

        let edit = json!({ "proxy_config": { "allowed_hosts": edited } });
        let told = preview(&mut h, &id, &edit).await;
        let mut told = told.expect_status(StatusCode::OK);
        told.as_object_mut().unwrap().remove("service_revision");
        let mut expected = impact(false, &[], false, false, false);
        expected["oauth_flows_cleared"] = cleared.into();
        assert_eq!(told, expected, "{hosts} -> {edited}");
        let patched = h.patch(&format!("/services/{id}"), edit).await;
        assert_eq!(patched.status, StatusCode::OK);

        let complete = async |h: &mut Harness, started: &Value| {
            let state = started["state"].as_str().unwrap().to_owned();
            let pending = h.state.store.get_oauth_flow(&state).await.unwrap();
            let done = h
                .open(&format!("/oauth/callback?code=c&state={state}"))
                .await;
            let location = done.headers["location"].to_str().unwrap().to_owned();
            (pending.is_some(), location.contains("oauth=connected"))
        };
        let survives = !cleared;
        let done = complete(&mut h, &started).await;
        assert_eq!(done, (survives, survives), "{hosts} -> {edited}");
        // Starting over works in any case.
        let again = h.post(&start, enroll).await.expect_status(StatusCode::OK);
        assert_eq!(complete(&mut h, &again).await, (true, true));
    }
}
