//! End-to-end tests through the live Axum router over real HTTP: management API,
//! WebAuthn start, vault lock lifecycle, PQ Recovery Kits, upstream OAuth 2.1
//! (DCR + PKCE via callback and paste-redirect), MCP gateway policy enforcement,
//! hybrid JIT approvals with ntfy alerts, Unlock + Approve, audit verification,
//! and embedded SPA serving.

use std::time::Duration;

use futures::StreamExt;
use mast_core::{SecretString, now_ms};
use mast_crypto::{PqRecoveryKeypair, unseal_recovery_kit};
use mast_server::demo::DemoServers;
use reqwest::header::{HeaderMap, LOCATION};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::agents::{initialize, rpc, tool_call};
use common::upstreams::demo_servers;
use common::{Harness, PASSWORD, Reply, id_of, respond, spawn};

const VAULT_PASSWORD: &str = "vault master password 42";

fn ram_locked_vault(master_password: &str) -> Value {
    json!({
        "slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked",
        "master_password": master_password,
    })
}

/// Steps up again, which some decisions need to have happened just before.
async fn step_up(h: &mut Harness) {
    h.post("/auth/step-up/password", json!({"password": PASSWORD}))
        .await
        .expect_status(StatusCode::OK);
}

#[tokio::test]
async fn http_api_lifecycle_auth_csrf_step_up_vaults_and_recovery() {
    let mut h = Harness::start().await;

    let health = h.get("/health").await.expect_status(StatusCode::OK);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["pq_tls_enabled"], true);

    let status = h.get("/auth/status").await;
    assert_eq!(status.body["initialized"], false);
    assert_eq!(status.body["authenticated"], false);

    // CSRF: mutating requests need X-MAST-CSRF, and a same-origin Origin when present.
    let setup = json!({"username": "admin", "display_name": "Admin", "password": PASSWORD});
    let no_csrf = h
        .send(h.browser(Method::POST, "/api/v1/auth/setup").json(&setup))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(no_csrf["error"]["code"], "forbidden");
    let cross_origin = h
        .api(Method::POST, "/auth/setup")
        .header("Origin", "https://evil.example")
        .json(&setup);
    h.send(cross_origin)
        .await
        .expect_status(StatusCode::FORBIDDEN);

    let setup = h
        .post("/auth/setup", setup)
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(setup["user"]["role"], "admin");
    assert_eq!(setup["default_vault"]["slug"], "personal");
    assert_eq!(setup["default_vault"]["lock_policy"], "auto_unlock");
    assert_eq!(setup["default_vault"]["unlocked"], true);
    h.post(
        "/auth/setup",
        json!({"username": "other", "display_name": "Other", "password": PASSWORD}),
    )
    .await
    .expect_status(StatusCode::CONFLICT);

    // Sessions: logout clears the cookie; bad passwords fail closed.
    assert_eq!(
        h.post("/auth/logout", json!({})).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(h.cookie.is_none());
    let me = h
        .get("/auth/me")
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    assert_eq!(me["error"]["code"], "unauthorized");
    h.post(
        "/auth/login",
        json!({"username": "admin", "password": "wrong password"}),
    )
    .await
    .expect_status(StatusCode::UNAUTHORIZED);
    let login = h
        .post(
            "/auth/login",
            json!({"username": "admin", "password": PASSWORD}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert!(login["step_up_valid_until"].as_i64().unwrap() > now_ms());
    let me = h.get("/auth/me").await;
    assert_eq!(me.body["user"]["username"], "admin");

    // Step-up enforcement on sensitive operations.
    h.set_step_up_age(3_600_000).await;
    let create = json!({"slug": "work", "display_name": "Work", "lock_policy": "auto_unlock"});
    let denied = h
        .post("/vaults", create.clone())
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["code"], "step_up_required");
    h.post("/auth/step-up/password", json!({"password": "nope nope"}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    step_up(&mut h).await;

    // Passkey registration start returns WebAuthn creation options for this RP.
    let passkey = h
        .post("/auth/passkeys/register/start", json!({"label": "Laptop"}))
        .await
        .expect_status(StatusCode::OK);
    assert!(passkey["challenge_id"].as_str().unwrap().len() >= 32);
    assert!(passkey["publicKey"]["challenge"].is_string());
    assert_eq!(passkey["publicKey"]["rp"]["id"], "localhost");
    h.post(
        "/auth/passkeys/register/finish",
        json!({
            "challenge_id": "unknown", "label": "x",
            "credential": {
                "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                "response": {"clientDataJSON": "", "attestationObject": ""},
                "extensions": {},
            },
        }),
    )
    .await
    .expect_status(StatusCode::UNAUTHORIZED);

    // Vault creation for both lock policies.
    let work = h.create_vault(create).await;
    assert_eq!(work["unlocked"], true);
    let missing_pw = h.post("/vaults", ram_locked_vault("short")).await;
    // A too-short master password is rejected. (Omitting it entirely is allowed once
    // the creator has a per-User PQ key: the Vault is PQ-wrapped to them, ADR-0006.)
    assert_eq!(missing_pw.status, StatusCode::UNPROCESSABLE_ENTITY);
    let secure = h.create_vault(ram_locked_vault(VAULT_PASSWORD)).await;
    let secure_id = id_of(&secure);
    let work_id = id_of(&work);
    let listed = h.get("/vaults").await;
    assert_eq!(listed.body["vaults"].as_array().unwrap().len(), 3);

    // Lock / Unlock / Panic Lock.
    let locked = h
        .post(&format!("/vaults/{secure_id}/lock"), json!({}))
        .await;
    assert_eq!(locked.body["vault"]["unlocked"], false);
    let kit_locked = h
        .post(&format!("/vaults/{secure_id}/recovery-kit"), json!({}))
        .await
        .expect_status(StatusCode::LOCKED);
    assert_eq!(kit_locked["error"]["code"], "vault_locked");
    h.post(
        &format!("/vaults/{secure_id}/unlock"),
        json!({"master_password": "not the password"}),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    let unlocked = h
        .post(
            &format!("/vaults/{secure_id}/unlock"),
            json!({"master_password": VAULT_PASSWORD}),
        )
        .await;
    assert_eq!(unlocked.body["vault"]["unlocked"], true);
    let panic = h.post("/vaults/panic-lock", json!({})).await;
    assert_eq!(panic.body["locked_vault_ids"], json!([secure_id]));
    let listed = h.get("/vaults").await;
    for vault in listed.body["vaults"].as_array().unwrap() {
        assert_eq!(vault["unlocked"], vault["lock_policy"] == "auto_unlock");
    }
    h.post(&format!("/vaults/{work_id}/lock"), json!({})).await;
    let host_unlock = h
        .post(&format!("/vaults/{work_id}/unlock"), json!({}))
        .await;
    assert_eq!(host_unlock.body["vault"]["unlocked"], true);
    h.post(
        &format!("/vaults/{secure_id}/unlock"),
        json!({"master_password": VAULT_PASSWORD}),
    )
    .await;

    // Hybrid ML-KEM-768 + X25519 Recovery Kit: generated keypair, then offline unseal.
    let kit = h
        .post(&format!("/vaults/{secure_id}/recovery-kit"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(kit["suite_id"], "mlkem768-x25519-xchacha20poly1305-v1");
    let secret = SecretString::new(kit["recovery_secret_key"].as_str().unwrap());
    let recovered = unseal_recovery_kit(kit["armored_kit"].as_str().unwrap(), &secret).unwrap();
    assert_eq!(recovered.vault_id.as_str(), secure_id);
    let live = h.state.keyring.get(&recovered.vault_id).unwrap();
    assert!(
        live.as_bytes() == recovered.vault_key.as_bytes(),
        "the Recovery Kit holds another Vault Key"
    );
    // Caller-supplied recipient: no secret key is ever returned.
    let keypair = PqRecoveryKeypair::generate();
    let kit = h
        .post(
            &format!("/vaults/{work_id}/recovery-kit"),
            json!({"recipient_public_key": keypair.public_key}),
        )
        .await;
    assert!(kit.body.get("recovery_secret_key").is_none());
    let recovered = unseal_recovery_kit(
        kit.body["armored_kit"].as_str().unwrap(),
        &keypair.secret_key,
    )
    .unwrap();
    assert_eq!(recovered.vault_id.as_str(), work_id);

    h.assert_audit_valid().await;
    let audit = h.get("/audit?limit=200").await;
    let types: Vec<&str> = audit.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["event_type"].as_str())
        .collect();
    for expected in [
        "auth.setup",
        "auth.denied",
        "vault.created",
        "vault.locked",
        "vault.unlock_failed",
        "vault.panic_lock",
        "vault.recovery_kit_exported",
    ] {
        assert!(types.contains(&expected), "missing {expected}");
    }
}

#[tokio::test]
async fn mcp_oauth_policy_jit_and_unlock_approve_end_to_end() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal_id) = h.setup_admin().await;

    // 1. Streamable HTTP service enrolled with OAuth 2.1 DCR + PKCE via /oauth/callback.
    let dns = h
        .create_service(
            &personal_id,
            json!({
                "slug": "dns", "display_name": "Demo DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http",
                "auth_mode": "oauth21", "audit_redaction_mode": "truncated_scrubbed"
            }),
        )
        .await;
    assert_eq!(dns["has_credential"], false);
    assert_eq!(dns["mcp_endpoint_path"], "/mcp/personal/dns");
    let dns_id = id_of(&dns);
    // A connection that cannot be audited is not made, and not reported as made.
    let start_path = format!("/services/{dns_id}/oauth/start");
    let server_callback = json!({"callback_mode": "server_callback"});
    let start = h.post(&start_path, server_callback.clone()).await;
    let start = start.expect_status(StatusCode::OK);
    let callback = h.authorize(start["authorize_url"].as_str().unwrap()).await;
    let failed = h.without_audit(respond(h.client.get(&callback))).await;
    let location = failed.headers()[LOCATION].to_str().unwrap();
    assert!(
        location.starts_with("/vaults/personal/services?oauth=error&"),
        "the failure is not reported"
    );
    let service = h.get(&format!("/services/{dns_id}")).await;
    assert_eq!(service.body["service"]["has_credential"], false);

    let start = h
        .post(&start_path, server_callback)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(start["callback_mode"], "server_callback");
    assert_eq!(start["redirect_uri"], format!("{}/oauth/callback", h.base));
    let callback = h.authorize(start["authorize_url"].as_str().unwrap()).await;
    assert!(
        callback.starts_with(&format!("{}/oauth/callback?", h.base)),
        "the OAuth callback is not at MAST"
    );
    let done = respond(h.client.get(&callback)).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        done.headers()[LOCATION].to_str().unwrap(),
        "/vaults/personal/services?oauth=connected&service=dns"
    );
    let service = h.get(&format!("/services/{dns_id}")).await;
    assert_eq!(service.body["service"]["has_credential"], true);
    assert_eq!(
        service.body["service"]["discovered_tools"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let sync = h
        .post(&format!("/services/{dns_id}/tools/sync"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(sync["tools"].as_array().unwrap().len(), 4);
    let audit = h.get("/audit?limit=5").await;
    let connected: Vec<_> = audit.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .take(3)
        .map(|event| {
            let meta = &event["sanitized_meta"];
            let tools = [&meta["tools_discovered"], &meta["tool_count"]];
            (
                event["event_type"].as_str().unwrap(),
                tools.map(Value::as_i64),
            )
        })
        .collect();
    assert_eq!(
        connected,
        [
            ("service.tools_synced", [None, Some(4)]),
            ("service.tools_synced", [None, Some(4)]),
            // Nothing was known of the tools before the first sync.
            ("service.oauth_connected", [Some(0), None]),
        ]
    );
    assert!(
        !sync.to_string().contains("demo_at_"),
        "raw upstream token leaked"
    );

    // 2. RAM-Locked vault service enrolled via paste-redirect.
    let secure = h.create_vault(ram_locked_vault(VAULT_PASSWORD)).await;
    let secure_id = id_of(&secure);
    let locked_dns = h
        .create_service(
            &secure_id,
            json!({
                "slug": "dns-prod", "display_name": "Prod DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http", "auth_mode": "oauth21"
            }),
        )
        .await;
    let locked_dns_id = id_of(&locked_dns);
    let start = h
        .post(
            &format!("/services/{locked_dns_id}/oauth/start"),
            json!({
                "callback_mode": "paste_redirect",
                "custom_redirect_uri": "http://127.0.0.1:4545/callback",
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    let redirect = h.authorize(start["authorize_url"].as_str().unwrap()).await;
    assert!(
        redirect.starts_with("http://127.0.0.1:4545/callback?"),
        "the redirect is not to the custom URI"
    );
    let pasted = h
        .post(
            &format!("/services/{locked_dns_id}/oauth/paste-redirect"),
            json!({"state": start["state"], "pasted_redirect_url": redirect}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(pasted["oauth_connected"], true);
    assert_eq!(pasted["tools_discovered"], 4);

    // 3. Legacy SSE service (callback enrollment) for the SSE proxy path.
    let legacy = h
        .create_service(
            &personal_id,
            json!({
                "slug": "dns-legacy", "display_name": "Legacy DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.sse_url(), "mcp_transport": "legacy_sse", "auth_mode": "oauth21"
            }),
        )
        .await;
    let legacy_id = id_of(&legacy);
    let start = h
        .post(
            &format!("/services/{legacy_id}/oauth/start"),
            json!({"callback_mode": "server_callback"}),
        )
        .await;
    let callback = h
        .authorize(start.body["authorize_url"].as_str().unwrap())
        .await;
    assert_eq!(
        respond(h.client.get(&callback)).await.status(),
        StatusCode::SEE_OTHER
    );
    let service = h.get(&format!("/services/{legacy_id}")).await;
    assert_eq!(
        service.body["service"]["discovered_tools"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    // 4. Agent, opaque Bearer token, Grants with 3-state Policy Rules, ntfy channel.
    let (agent_id, token) = h.agent_with_token("laptop").await;
    assert!(token.starts_with("mast_ag_"));
    let agents = h.get("/agents").await;
    assert!(
        !agents.body.to_string().contains(&token),
        "plaintext token must be returned once only"
    );
    let rules = json!([
        {"capability": "list_zones", "effect": "allow"},
        {"capability": "get_dns_records", "effect": "allow"},
        {"capability": "create_dns_record", "effect": "ask"},
        {"capability": "delete_zone", "effect": "deny"}
    ]);
    for service_id in [&dns_id, &locked_dns_id, &legacy_id] {
        let grant = h
            .post(
                "/grants",
                json!({
                    "agent_id": agent_id, "service_id": service_id,
                    "unknown_tool_action": "deny", "rules": rules,
                }),
            )
            .await
            .expect_status(StatusCode::CREATED);
        assert_eq!(grant["grant"]["rules"].as_array().unwrap().len(), 4);
    }
    let channel = h
        .post(
            "/notifications/channels",
            json!({
                "kind": "ntfy", "display_name": "Phone",
                "config": {
                    "server_url": demo.ntfy.base_url, "topic": "mast-demo", "access_token": "",
                    "allow_loopback": true,
                },
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert!(
        channel["channel"]["target_preview"]
            .as_str()
            .unwrap()
            .starts_with("ntfy http://127.0.0.1")
    );
    let channel_id = channel["channel"]["id"].as_str().unwrap();
    let test = h
        .post(
            &format!("/notifications/channels/{channel_id}/test"),
            json!({}),
        )
        .await;
    assert_eq!(test.body["delivered"], true);
    assert_eq!(demo.ntfy.alerts().len(), 1);

    // 5. Fail-closed Agent auth.
    let init = initialize();
    let missing = h
        .client
        .post(h.url("/mcp/personal/dns"))
        .header("Accept", "application/json, text/event-stream")
        .json(&init);
    let missing = Reply::read(respond(missing).await).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(missing.headers.contains_key("www-authenticate"));
    let fake = "mast_ag_AAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        h.mcp("/mcp/personal/dns", fake, init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.mcp("/mcp/personal/dns", "not-a-token", init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.mcp("/mcp/personal/nope", &token, init.clone(), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // 6. Streamable HTTP session, filtered tools/list.
    let initialized = h.mcp("/mcp/personal/dns", &token, init.clone(), None).await;
    assert_eq!(initialized.status, StatusCode::OK);
    let session = initialized.headers["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        !session.starts_with("demo_session"),
        "upstream session id must not leak"
    );
    let notified = h
        .mcp(
            "/mcp/personal/dns",
            &token,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            Some(&session),
        )
        .await;
    assert!(notified.status.is_success());
    let list = h
        .mcp(
            "/mcp/personal/dns",
            &token,
            rpc(2, "tools/list", json!({})),
            Some(&session),
        )
        .await
        .expect_status(StatusCode::OK);
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        ["list_zones", "get_dns_records", "create_dns_record"]
    );
    assert!(
        tools[2]["description"]
            .as_str()
            .unwrap()
            .contains("Requires human approval")
    );

    // 7. allow → executed upstream with the brokered credential, never exposed.
    let allowed = h
        .mcp(
            "/mcp/personal/dns",
            &token,
            tool_call(3, "list_zones", json!({})),
            Some(&session),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(allowed["result"]["isError"], false, "the tool call failed");
    assert!(allowed.to_string().contains("example.com"));
    assert!(!allowed.to_string().contains("demo_at_"));

    // 8. deny → structured refusal, never reaches the upstream.
    let denied = h
        .mcp(
            "/mcp/personal/dns",
            &token,
            tool_call(4, "delete_zone", json!({"zone": "example.com"})),
            Some(&session),
        )
        .await;
    assert_eq!(denied.body["result"]["isError"], true);
    assert_eq!(
        denied.body["result"]["structuredContent"]["mast_error"],
        "policy_denied"
    );
    assert!(
        demo.upstream
            .executed_tools()
            .iter()
            .all(|t| t.tool != "delete_zone")
    );

    // 9. ask → ntfy alert + inline hybrid approval returns the real result in one turn.
    let args = json!({"zone": "example.com", "type": "TXT", "name": "_demo.example.com", "content": "hello"});
    let call = tool_call(5, "create_dns_record", args);
    let pending_call = spawn(h.mcp_request("/mcp/personal/dns", &token, call, Some(&session)));
    let approval = h.wait_for_pending("dns").await;
    assert_eq!(approval["capability"], "create_dns_record");
    assert_eq!(approval["vault_locked"], false);
    wait_for_alerts(&demo, 2).await;
    let alert = demo.ntfy.alerts().last().cloned().unwrap();
    assert!(alert.title.unwrap().contains("create_dns_record"));
    assert!(
        alert
            .click
            .unwrap()
            .ends_with(&format!("/approve/{}", approval["id"].as_str().unwrap()))
    );
    step_up(&mut h).await;
    h.decide(&id_of(&approval), json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let result = pending_call.await.unwrap().body;
    assert_eq!(result["result"]["isError"], false, "the tool call failed");
    assert!(result.to_string().contains("_demo.example.com"));
    assert!(
        demo.upstream
            .executed_tools()
            .iter()
            .any(|t| t.tool == "create_dns_record")
    );

    // 9b. Scrubbed arguments: the approval card never shows the secret, and the
    // approval stays bound to the exact real call.
    let secret_args = json!({"zone": "example.com", "type": "TXT", "name": "_key.example.com", "content": "sk-livesecretvalue123"});
    let call = tool_call(7, "create_dns_record", secret_args);
    let secret_call = spawn(h.mcp_request("/mcp/personal/dns", &token, call, None));
    let approval = h.wait_for_pending("dns").await;
    assert!(
        approval["sanitized_args"]["content"] == "[REDACTED]",
        "the secret is not masked"
    );
    assert!(approval["sanitized_args"].get("_mast_call_hash").is_none());
    assert_eq!(approval["call_hash_hex"].as_str().unwrap().len(), 128);
    wait_for_alerts(&demo, 3).await;
    assert!(
        !demo
            .ntfy
            .alerts()
            .last()
            .unwrap()
            .message
            .contains("sk-livesecret")
    );
    step_up(&mut h).await;
    h.decide(&id_of(&approval), json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let result = secret_call.await.unwrap().body;
    assert_eq!(result["result"]["isError"], false, "the tool call failed");

    // 10. Revoked tokens fail closed.
    let second = h
        .post(
            &format!("/agents/{agent_id}/tokens"),
            json!({"label": "temp"}),
        )
        .await;
    let second_token = second.body["plaintext_token"].as_str().unwrap().to_owned();
    assert_eq!(
        h.mcp("/mcp/personal/dns", &second_token, init.clone(), None)
            .await
            .status,
        StatusCode::OK
    );
    h.delete(&format!(
        "/agents/{agent_id}/tokens/{}",
        second.body["token"]["id"].as_str().unwrap()
    ))
    .await
    .expect_status(StatusCode::NO_CONTENT);
    assert_eq!(
        h.mcp("/mcp/personal/dns", &second_token, init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // 11. Unlock + Approve on a locked RAM-Locked Vault.
    h.post(&format!("/vaults/{secure_id}/lock"), json!({}))
        .await;
    let locked_args = json!({"zone": "demo.test", "type": "A", "name": "www.demo.test", "content": "203.0.113.5"});
    let call = tool_call(6, "create_dns_record", locked_args);
    let locked_call = spawn(h.mcp_request("/mcp/secure/dns-prod", &token, call, None));
    let approval = h.wait_for_pending("dns-prod").await;
    assert_eq!(approval["vault_locked"], true);
    wait_for_alerts(&demo, 4).await;
    assert!(
        demo.ntfy
            .alerts()
            .last()
            .unwrap()
            .message
            .contains("[Vault Locked]")
    );
    step_up(&mut h).await;
    let approval_id = id_of(&approval);
    let needs_password = h
        .decide(&approval_id, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::LOCKED);
    assert_eq!(needs_password["error"]["code"], "vault_locked");
    let decided = h
        .decide(
            &approval_id,
            json!({"decision": "approve_once", "vault_master_password": VAULT_PASSWORD}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(decided["vault_unlocked"], true);
    let result = locked_call.await.unwrap().body;
    assert_eq!(result["result"]["isError"], false, "the tool call failed");
    assert!(result.to_string().contains("www.demo.test"));

    // 12. Legacy SSE through MAST: endpoint rewrite + filtered tools/list on the stream.
    let stream = h
        .agent_request(Method::GET, "/mcp/personal/dns-legacy/sse", &token)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    let mut events = stream.bytes_stream();
    let mut buffer = String::new();
    let endpoint =
        read_sse_until(&mut events, &mut buffer, |b| b.contains("event: endpoint")).await;
    let endpoint = endpoint
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap()
        .trim()
        .to_owned();
    assert!(
        endpoint.starts_with("/mcp/personal/dns-legacy/messages?session="),
        "the endpoint is not rewritten to MAST"
    );
    for body in [
        init.clone(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        rpc(2, "tools/list", json!({})),
    ] {
        let reply = h
            .as_agent(Method::POST, &endpoint, &token, Some(body))
            .await;
        assert!(reply.status.is_success(), "{}", reply.status);
    }
    let listed = read_sse_until(&mut events, &mut buffer, |b| b.contains("\"id\":2")).await;
    assert!(listed.contains("list_zones") && !listed.contains("delete_zone"));
    drop(events);

    // 13. Audit chain intact and refusals recorded.
    h.assert_audit_valid().await;
    let audit = h.get("/audit?limit=500").await;
    let events = audit.body["events"].as_array().unwrap();
    let has = |event_type: &str, decision: &str| {
        events
            .iter()
            .any(|e| e["event_type"] == event_type && e["decision"] == decision)
    };
    assert!(has("auth.denied", "deny"));
    assert!(has("mcp.tool_call", "allow"));
    assert!(has("mcp.tool_call", "deny"));
    assert!(has("approval.requested", "ask"));
    assert!(has("approval.decided", "allow"));
    assert!(has("vault.unlocked", "info"));
    assert!(
        !audit.body.to_string().contains("demo_at_") && !audit.body.to_string().contains(&token)
    );
}

async fn wait_for_alerts(demo: &DemoServers, count: usize) {
    for _ in 0..100 {
        if demo.ntfy.alerts().len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "expected {count} ntfy alerts, got {}",
        demo.ntfy.alerts().len()
    );
}

async fn read_sse_until(
    events: &mut (impl futures::Stream<Item = reqwest::Result<bytes::Bytes>> + Unpin),
    buffer: &mut String,
    done: impl Fn(&str) -> bool,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(end) = buffer.find("\n\n") {
            let event: String = buffer.drain(..end + 2).collect();
            if done(&event) {
                return event;
            }
            continue;
        }
        let chunk = tokio::time::timeout_at(deadline, events.next())
            .await
            .expect("timed out waiting for SSE event")
            .expect("SSE stream ended")
            .unwrap();
        buffer.push_str(&String::from_utf8_lossy(&chunk).replace("\r\n", "\n"));
    }
}

#[tokio::test]
async fn embedded_spa_and_json_404s() {
    let mut h = Harness::start().await;
    let header = |headers: &HeaderMap, name: &str| headers[name].to_str().unwrap().to_owned();
    let index = h.client.get(h.url("/")).send().await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert!(header(index.headers(), "content-type").starts_with("text/html"));
    assert_eq!(index.headers()["x-frame-options"], "DENY");
    assert!(header(index.headers(), "content-security-policy").contains("frame-ancestors 'none'"));
    // As sent: `Reply` would accept a JSON string that contains the page.
    let html = index.text().await.unwrap();
    assert!(html.to_ascii_lowercase().starts_with("<!doctype html"));
    assert!(html.contains("<title>MAST</title>"));
    let built = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../web/apps/ui/dist/assets")
        .exists();
    if built {
        let asset = html
            .split('"')
            .find(|s| s.starts_with("/assets/") && s.ends_with(".js"))
            .expect("built index references hashed assets");
        let script = h.open(asset).await;
        assert_eq!(script.status, StatusCode::OK);
        assert!(header(&script.headers, "content-type").contains("javascript"));
        assert!(header(&script.headers, "cache-control").contains("immutable"));
    }

    let deep = h.client.get(h.url("/vaults/personal/services"));
    let deep = deep.send().await.unwrap();
    assert_eq!(deep.status(), StatusCode::OK);
    assert!(
        deep.text().await.unwrap() == html,
        "the deep link serves another page"
    );
    let missing_asset = h.open("/assets/missing-file.js").await;
    assert_eq!(missing_asset.status, StatusCode::NOT_FOUND);

    for path in [
        "/api/v1/unknown",
        "/api/v1/vaults/x/y/z",
        "/mcp/unknown",
        "/oauth/unknown",
        "/oauth2/unknown",
        "/proxy",
        // MCP clients probe the RFC 9728 path-suffixed form first and only fall back
        // to the root document on a 404, never on an HTML 200.
        "/.well-known/oauth-protected-resource/mcp/personal/dns",
        "/.well-known/openid-configuration",
    ] {
        let reply = h.open(path).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.body["error"]["code"], "not_found", "{path}");
    }
}

#[tokio::test]
async fn setup_requires_at_least_twelve_password_characters() {
    let mut h = Harness::start().await;
    let setup = |password: &str| json!({"username": "admin", "display_name": "Admin", "password": password});
    h.post("/auth/setup", setup("abcdefghijé"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    h.post("/auth/setup", setup("abcdefghijék"))
        .await
        .expect_status(StatusCode::CREATED);
}
