mod common;

use common::Harness;
use mast_core::{AuditCheckpoint, AuditRecord};
use mast_store::AuditRepo;
use mast_store::AuditTestSupport;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn verification_pages_from_the_checkpoint_and_reports_the_first_corrupt_row() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let store = h.state.store.clone();
    let first = store
        .list_audit_events_after_seq(0, 1)
        .await
        .unwrap()
        .remove(0);
    for i in 0..1001 {
        store
            .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(i))
            .await
            .unwrap();
    }
    let all = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(all["valid"], true);
    assert_eq!(all["checkpoint_seq"], Value::Null);
    let count = all["checked_count"].as_i64().unwrap();
    assert!(count >= 1002);
    store
        .record_checkpoint_and_prune_audit(&AuditCheckpoint {
            seq: 1,
            event_hash: first.event_hash.clone(),
            archived_count: 1,
            archive_sha256: vec![1; 32],
            archived_at: 1,
        })
        .await
        .unwrap();
    let live = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(live["valid"], true);
    assert_eq!(live["checked_count"], count);
    assert_eq!(live["checkpoint_seq"], 1);
    assert_eq!(live["checkpoint_hash_hex"], hex::encode(first.event_hash));
    assert_ne!(live["head_hash_hex"], all["head_hash_hex"]);
    assert_eq!(live["archive_sha256_hex"], "01".repeat(32));
    assert_eq!(live["archived_at"], 1);

    store
        .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(1002))
        .await
        .unwrap();
    store.alter_audit_reason(count + 2).await.unwrap();
    let bad = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bad["valid"], false);
    assert_eq!(bad["first_invalid_seq"], count + 2);
    assert_eq!(bad["checked_count"], count + 1);
    assert_eq!(bad["head_hash_hex"], live["head_hash_hex"]);

    // Move the bad suffix behind the cursor. The remaining live chain alone would verify.
    store.move_audit_event(count + 2, 1).await.unwrap();
    let stray = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(stray["valid"], false);
    assert_eq!(stray["first_invalid_seq"], 1);
    assert_eq!(stray["checked_count"], 1);
    assert_eq!(stray["head_hash_hex"], Value::Null);
}

#[tokio::test]
async fn event_filters_are_exact_intersect_with_exclusions_and_validate_both_lists() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    h.create_agent("build").await;
    for (query, expected) in [
        (
            "event_type=auth.setup,agent.created&exclude_event_types=auth.setup",
            vec!["agent.created"],
        ),
        ("event_type=auth.setup", vec!["auth.setup"]),
        ("event_type=auth.set", vec![]),
        (
            "event_type=auth.setup&exclude_event_types=auth.setup",
            vec![],
        ),
    ] {
        let body = h
            .get(&format!("/audit?{query}"))
            .await
            .expect_status(StatusCode::OK);
        let types: Vec<_> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(types, expected, "{query}");
    }
    for key in ["event_type", "exclude_event_types"] {
        for value in [
            "",
            "a,,b",
            "a,",
            "UPPER",
            "a%20b",
            "%C3%A9",
            "a*b",
            &"x".repeat(129),
            &["a"; 33].join(","),
        ] {
            let body = h
                .get(&format!("/audit?{key}={value}"))
                .await
                .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(body["error"]["code"], "validation_error");
        }
        h.get(&format!("/audit?{key}={}", ["a.b_9-d"; 32].join(",")))
            .await
            .expect_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn a_checkpoint_requires_a_matching_live_archive_event_even_when_all_links_verify() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let store = h.state.store.clone();
    let first = store
        .list_audit_events_after_seq(0, 1)
        .await
        .unwrap()
        .remove(0);
    let retained = store
        .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(1))
        .await
        .unwrap();
    store
        .record_checkpoint_and_prune_audit(&AuditCheckpoint {
            seq: 1,
            event_hash: first.event_hash,
            archived_count: 1,
            archive_sha256: vec![1; 32],
            archived_at: 2,
        })
        .await
        .unwrap();

    store.alter_archive_digest().await.unwrap();
    let changed = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(changed["valid"], false);
    assert_eq!(changed["first_invalid_seq"], 2);
    assert_eq!(changed["checked_count"], retained.seq);

    // Removing the archive event leaves the old head intact, as with a forged checkpoint.
    for last in [retained.seq, 1] {
        store.truncate_audit_after(last).await.unwrap();
        let missing = h
            .post("/audit/verify", json!({}))
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(missing["valid"], false);
        assert_eq!(missing["first_invalid_seq"], 2);
        assert_eq!(missing["checked_count"], last - 1);
    }
}

#[tokio::test]
async fn per_token_attribution_spans_all_broker_planes_approvals_filtering_and_user_isolation() {
    use std::sync::Arc;

    use axum::Router;
    use axum::routing::{any, post};
    use common::agents::{rpc, tool_call};
    use common::upstreams::{loopback, serve};
    use common::{PASSWORD, id_of, spawn};
    use mast_broker::{MitmCa, MitmProxyServer};
    use reqwest::Method;

    const SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    // Enable passthrough on the Vault so we can exercise both MITM proxy_call and proxy_passthrough.
    h.patch(
        &format!("/vaults/{vault_id}"),
        json!({ "unmatched_host_policy": "passthrough" }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Start the explicit HTTP/CONNECT MITM proxy listener backed by the server's HttpBroker.
    mast_crypto::install_pq_crypto_provider().unwrap();
    let proxy_listener = loopback().await;
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let ca = Arc::new(MitmCa::generate().unwrap());
    let ca_cert = reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap();
    let mitm = Arc::new(
        MitmProxyServer::new(h.state.http_broker.clone(), ca).with_passthrough_egress_policy(
            mast_egress::EgressPolicy {
                allow_loopback: true,
                ..Default::default()
            },
        ),
    );
    tokio::spawn(mitm.serve(proxy_listener));

    // Mock MCP upstream supporting initialize, tools/list, tools/call, prompts/get, resources/read.
    let mcp_upstream = serve(Router::new().route(
        "/mcp",
        post(|axum::Json(req): axum::Json<Value>| async move {
            let id = req["id"].clone();
            let result = match req["method"].as_str().unwrap_or("") {
                "initialize" => json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {}, "prompts": {}, "resources": {} },
                    "serverInfo": { "name": "mock-mcp", "version": "1.0" },
                }),
                "tools/list" => json!({
                    "tools": [
                        { "name": "ping_tool", "description": "Ping", "inputSchema": { "type": "object" } },
                        { "name": "ask_tool", "description": "Needs approval", "inputSchema": { "type": "object" } },
                        { "name": "deny_tool", "description": "Denied", "inputSchema": { "type": "object" } },
                    ]
                }),
                "tools/call" => json!({ "content": [{ "type": "text", "text": "ok" }] }),
                "prompts/get" => json!({ "messages": [] }),
                "resources/read" => json!({ "contents": [] }),
                _ => json!({}),
            };
            axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
        }),
    ))
    .await;

    // Mock HTTP upstream for reverse proxy + MITM proxy_call + MITM passthrough.
    let http_listener = loopback().await;
    let http_port = http_listener.local_addr().unwrap().port();
    let http_upstream = format!("http://127.0.0.1:{http_port}");
    tokio::spawn(async move {
        let app = Router::new().fallback(any(|| async { "upstream-ok" }));
        axum::serve(http_listener, app).await.unwrap();
    });

    // Create MCP, HTTP, SSH CA, GenericSecret Services, plus a Bundle.
    let mcp_id = id_of(
        &h.create_service(
            &vault_id,
            json!({
                "slug": "mcp",
                "display_name": "MCP",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_upstream}/mcp"),
                "mcp_transport": "streamable_http",
                "auth_mode": "none",
                "audit_redaction_mode": "truncated_scrubbed",
            }),
        )
        .await,
    );
    h.post(&format!("/services/{mcp_id}/tools/sync"), json!({}))
        .await
        .expect_status(StatusCode::OK);

    let http_id = id_of(
        &h.create_service(
            &vault_id,
            json!({
                "slug": "api",
                "display_name": "API",
                "service_kind": "http_upstream",
                "upstream_url": http_upstream,
                "auth_mode": "none",
                "proxy_config": {
                    "allowed_hosts": ["api.widgets.test"],
                    "allow_loopback": true,
                },
            }),
        )
        .await,
    );

    let ssh_id = id_of(
        &h.create_service(
            &vault_id,
            json!({
                "slug": "bastion",
                "display_name": "Bastion",
                "service_kind": "ssh_target",
                "auth_mode": "ssh_ca",
                "upstream_url": "ssh://bastion.example.test:22",
                "generate_ssh_ca": true,
            }),
        )
        .await,
    );

    let secret_id = id_of(
        &h.create_service(
            &vault_id,
            json!({
                "slug": "breakglass",
                "display_name": "Breakglass",
                "service_kind": "generic_secret",
                "auth_mode": "none",
                "generic_login": {
                    "username": "ops",
                    "password": "ops-secret-password-never-log",
                    "allow_break_glass_checkout": true,
                },
            }),
        )
        .await,
    );

    h.post(
        "/bundles",
        json!({
            "slug": "dev",
            "display_name": "Dev Bundle",
            "services": [{ "service_id": mcp_id, "tool_prefix": "m" }],
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    // Create ONE Agent (`workstation-work`) and mint THREE tokens on it (`codex`, `claude-code`, unlabeled).
    let agent_id = h.create_agent("workstation-work").await;
    let mint = async |h: &mut Harness, label: &str| {
        let res = h
            .post(
                &format!("/agents/{agent_id}/tokens"),
                json!({ "label": label }),
            )
            .await
            .expect_status(StatusCode::CREATED);
        (
            id_of(&res["token"]),
            res["token"]["token_prefix"].as_str().unwrap().to_owned(),
            res["plaintext_token"].as_str().unwrap().to_owned(),
        )
    };
    let (codex_id, codex_prefix, codex_bearer) = mint(&mut h, "codex").await;
    let (claude_id, claude_prefix, claude_bearer) = mint(&mut h, "claude-code").await;
    // Also seed a legacy/unlabeled AgentToken row (`label = ""`) to verify prefix fallback.
    let (plain_id, plain_prefix, plain_bearer) = {
        use mast_core::{AgentId, AgentToken, AgentTokenId};
        use mast_store::AgentRepo;
        let generated = mast_crypto::generate_agent_token();
        let id = AgentTokenId::new();
        let row = AgentToken {
            id: id.clone(),
            agent_id: AgentId::from(agent_id.as_str()),
            label: String::new(),
            token_prefix: generated.prefix.clone(),
            token_hash: generated.hash.clone(),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: mast_core::now_ms(),
        };
        h.state.store.create_agent_token(&row).await.unwrap();
        (
            id.to_string(),
            generated.prefix,
            generated.plaintext.expose_secret().to_owned(),
        )
    };

    // Configure Grants once on the shared Agent across all 4 Services.
    h.grant(
        &agent_id,
        &mcp_id,
        json!([
            { "capability": "ping_tool", "effect": "allow" },
            { "capability": "ask_tool", "effect": "ask" },
            { "capability": "deny_tool", "effect": "deny" },
            { "capability": "prompt:daily", "effect": "allow" },
            { "capability": "resource:*", "effect": "allow" },
        ]),
    )
    .await;
    h.grant(
        &agent_id,
        &http_id,
        json!([{ "capability": "GET /widgets", "effect": "allow" }]),
    )
    .await;
    h.grant(
        &agent_id,
        &ssh_id,
        json!([{ "capability": "ssh:sign", "effect": "allow" }]),
    )
    .await;
    h.grant(
        &agent_id,
        &secret_id,
        json!([{ "capability": "secret:checkout", "effect": "allow" }]),
    )
    .await;

    // 1. MCP Gateway: tools/call (allow + deny + ask), prompts/get, resources/read.
    h.mcp(
        "/mcp/personal/mcp",
        &codex_bearer,
        tool_call(2, "ping_tool", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);
    h.mcp(
        "/mcp/personal/mcp",
        &codex_bearer,
        rpc(3, "prompts/get", json!({ "name": "daily" })),
        None,
    )
    .await
    .expect_status(StatusCode::OK);
    h.mcp(
        "/mcp/personal/mcp",
        &codex_bearer,
        rpc(
            4,
            "resources/read",
            json!({ "uri": "https://docs.example.test/runbook" }),
        ),
        None,
    )
    .await
    .expect_status(StatusCode::OK);

    // Held `ask_tool` with `codex` snapshots token attribution onto ApprovalRequestDto.
    let held_codex = spawn(h.mcp_request(
        "/mcp/personal/mcp",
        &codex_bearer,
        tool_call(5, "ask_tool", json!({ "step": 1 })),
        None,
    ));
    let pending_codex = h.wait_for_pending("mcp").await;
    assert_eq!(pending_codex["agent_token_id"], codex_id);
    assert_eq!(pending_codex["agent_token_prefix"], codex_prefix);
    assert_eq!(pending_codex["agent_token_label"], "codex");
    let pending_codex_id = id_of(&pending_codex);
    h.decide(&pending_codex_id, json!({ "decision": "approve_once" }))
        .await
        .expect_status(StatusCode::OK);
    held_codex.await.unwrap().expect_status(StatusCode::OK);

    // Held `ask_tool` with unlabeled token stores null label + valid prefix on ApprovalRequestDto.
    let held_plain = spawn(h.mcp_request(
        "/mcp/personal/mcp",
        &plain_bearer,
        tool_call(6, "ask_tool", json!({ "step": 2 })),
        None,
    ));
    let pending_plain = h.wait_for_pending("mcp").await;
    assert_eq!(pending_plain["agent_token_id"], plain_id);
    assert_eq!(pending_plain["agent_token_prefix"], plain_prefix);
    assert_eq!(pending_plain["agent_token_label"], Value::Null);
    h.decide(&id_of(&pending_plain), json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::OK);
    held_plain.await.unwrap().expect_status(StatusCode::OK);

    // MCP deny + Bundle tools/list & tools/call using `claude-code` token.
    h.mcp(
        "/mcp/personal/mcp",
        &claude_bearer,
        tool_call(7, "deny_tool", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);
    h.mcp(
        "/mcp/bundles/dev",
        &claude_bearer,
        rpc(8, "tools/list", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);
    h.mcp(
        "/mcp/bundles/dev",
        &claude_bearer,
        tool_call(9, "m__ping_tool", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);
    h.mcp(
        "/mcp/bundles/dev",
        &claude_bearer,
        tool_call(10, "unknown__tool", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);

    // 2. Outbound HTTP reverse proxy (`/proxy/...`) with `codex`, plus MITM proxy with both tokens.
    h.as_agent(
        Method::GET,
        "/proxy/personal/api/widgets",
        &codex_bearer,
        None,
    )
    .await
    .expect_status(StatusCode::OK);

    let mitm_codex = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .proxy(
            reqwest::Proxy::all(&proxy_url)
                .unwrap()
                .basic_auth(&codex_bearer, "personal"),
        )
        .build()
        .unwrap();
    let res = mitm_codex
        .get("https://api.widgets.test/widgets")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // MITM matched proxy_call + unmatched-host passthrough with `claude-code`.
    let mitm_claude = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .proxy(
            reqwest::Proxy::all(&proxy_url)
                .unwrap()
                .basic_auth(&claude_bearer, "personal"),
        )
        .build()
        .unwrap();
    let res = mitm_claude
        .get("https://api.widgets.test/widgets")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let passthrough_res = mitm_claude
        .get(format!("{http_upstream}/unmatched"))
        .send()
        .await
        .unwrap();
    assert_eq!(passthrough_res.status(), StatusCode::OK);

    // 3. OpenSSH CA certificate signing with `codex`.
    h.as_agent(
        Method::POST,
        &format!("/api/v1/services/{ssh_id}/ssh/sign"),
        &codex_bearer,
        Some(json!({
            "public_key": SSH_PUBKEY,
            "principals": ["deploy"],
            "ttl_seconds": 60,
        })),
    )
    .await
    .expect_status(StatusCode::OK);

    // 4. Generic secret break-glass checkout with `claude-code`.
    h.as_agent(
        Method::POST,
        &format!("/api/v1/services/{secret_id}/secret/checkout"),
        &claude_bearer,
        Some(json!({ "reason": "incident response" })),
    )
    .await
    .expect_status(StatusCode::OK);

    // 5. Revoking `codex` still attributes subsequent `auth.denied` attempts and preserves history!
    h.delete(&format!("/agents/{agent_id}/tokens/{codex_id}"))
        .await
        .expect_status(StatusCode::NO_CONTENT);
    h.as_agent(
        Method::GET,
        &format!("/api/v1/services/{ssh_id}/ssh/ca-pubkey"),
        &codex_bearer,
        None,
    )
    .await
    .expect_status(StatusCode::UNAUTHORIZED);

    // Approval history preserves token snapshot metadata even after token revocation.
    let approval_detail = h
        .get(&format!("/approvals/{pending_codex_id}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(approval_detail["approval"]["agent_token_id"], codex_id);
    assert_eq!(
        approval_detail["approval"]["agent_token_prefix"],
        codex_prefix
    );
    assert_eq!(approval_detail["approval"]["agent_token_label"], "codex");

    // Verify `?agent_token_id=` separates `codex` vs `claude-code` vs unlabeled cleanly.
    let codex_audit = h
        .get(&format!("/audit?agent_token_id={codex_id}&limit=100"))
        .await
        .expect_status(StatusCode::OK);
    let codex_events = codex_audit["events"].as_array().unwrap();
    let codex_types: Vec<&str> = codex_events
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    for expected in [
        "mcp.tool_call",
        "mcp.prompts_get",
        "mcp.resources_read",
        "http.proxy_call",
        "ssh.cert_signed",
        "auth.denied",
    ] {
        assert!(
            codex_types.contains(&expected),
            "missing {expected} in codex events: {codex_types:?}"
        );
    }
    for ev in codex_events {
        assert_eq!(ev["actor_id"], agent_id);
        assert_eq!(ev["agent_token_id"], codex_id);
        assert_eq!(ev["agent_token_prefix"], codex_prefix);
        assert_eq!(ev["agent_token_label"], "codex");
    }

    let claude_audit = h
        .get(&format!("/audit?agent_token_id={claude_id}&limit=100"))
        .await
        .expect_status(StatusCode::OK);
    let claude_events = claude_audit["events"].as_array().unwrap();
    let claude_types: Vec<&str> = claude_events
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    for expected in [
        "mcp.tool_call",
        "mcp.bundle_tools_list",
        "mcp.bundle_tool_call",
        "http.proxy_call",
        "http.proxy_passthrough",
        "secret.break_glass_checkout",
    ] {
        assert!(
            claude_types.contains(&expected),
            "missing {expected} in claude events: {claude_types:?}"
        );
    }
    for ev in claude_events {
        assert_eq!(ev["actor_id"], agent_id);
        assert_eq!(ev["agent_token_id"], claude_id);
        assert_eq!(ev["agent_token_prefix"], claude_prefix);
        assert_eq!(ev["agent_token_label"], "claude-code");
    }

    let plain_audit = h
        .get(&format!("/audit?agent_token_id={plain_id}&limit=100"))
        .await
        .expect_status(StatusCode::OK);
    let plain_events = plain_audit["events"].as_array().unwrap();
    assert!(!plain_events.is_empty());
    for ev in plain_events {
        assert_eq!(ev["agent_token_id"], plain_id);
        assert_eq!(ev["agent_token_prefix"], plain_prefix);
        assert_eq!(ev["agent_token_label"], Value::Null);
    }

    // Raw token secrets must NEVER appear anywhere in the audit log.
    let full_text = h.audit_text().await;
    assert!(
        !full_text.contains(&codex_bearer)
            && !full_text.contains(&claude_bearer)
            && !full_text.contains(&plain_bearer)
            && !full_text.contains("ops-secret-password-never-log")
    );
    h.assert_audit_valid().await;

    // 6. Cross-User fail-closed isolation: non-Admin Member `bob` cannot enumerate Alice's token IDs.
    let (bob_cookie, _, _) = h.invite_user("bob", PASSWORD).await;
    let bob_view = h
        .req_with_cookie(
            Method::GET,
            &format!("/audit?agent_token_id={codex_id}"),
            None,
            bob_cookie.as_deref(),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bob_view["events"], json!([]));

    // 7. Explicit empty `agent_token_id=`, whitespace, malformed values, and pasted `mast_ag_...`
    // bearer secrets all reject with 422 (omit `agent_token_id` to list all tokens).
    for invalid in [
        "",
        "%20",
        "bad%20id",
        "bad%0Aid",
        &"x".repeat(129),
        &codex_bearer,
        "mast_ag_aaaaaaaaaaaa_secret",
    ] {
        let err = h
            .get(&format!("/audit?agent_token_id={invalid}"))
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err["error"]["code"], "validation_error");
    }
}

#[tokio::test]
async fn cross_owner_grant_hides_foreign_agent_token_attribution_from_non_admin_vault_owner() {
    use common::agents::rpc;
    use common::{PASSWORD, id_of};
    use reqwest::Method;

    let mut h = Harness::start().await;
    h.setup_admin().await;
    let admin_cookie = h.cookie.clone();

    let (carol_cookie, _, carol_vault) = h.invite_user("carol", PASSWORD).await;
    let (bob_cookie, _, bob_vault) = h.invite_user("bob", PASSWORD).await;

    // Non-Admin Carol creates her Agent, mints a labeled token, and sets up her own Service + Bundle.
    h.cookie = carol_cookie.clone();
    let alice_agent = h.create_agent("workstation-work").await;
    let minted = h
        .post(
            &format!("/agents/{alice_agent}/tokens"),
            json!({ "label": "codex" }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let alice_tok_id = id_of(&minted["token"]);
    let alice_tok_prefix = minted["token"]["token_prefix"].as_str().unwrap().to_owned();
    let alice_bearer = minted["plaintext_token"].as_str().unwrap().to_owned();

    let alice_http = id_of(
        &h.create_service(
            &carol_vault,
            json!({
                "slug": "alice-api",
                "display_name": "Alice API",
                "service_kind": "http_upstream",
                "upstream_url": "https://alice.example.test",
                "auth_mode": "none",
            }),
        )
        .await,
    );
    let alice_mcp = id_of(
        &h.create_service(
            &carol_vault,
            json!({
                "slug": "alice-mcp",
                "display_name": "Alice MCP",
                "service_kind": "mcp_remote",
                "upstream_url": "https://alice-mcp.example.test/mcp",
                "auth_mode": "none",
            }),
        )
        .await,
    );
    h.grant(
        &alice_agent,
        &alice_http,
        json!([{ "capability": "GET /v1/items", "effect": "deny" }]),
    )
    .await;
    h.grant(
        &alice_agent,
        &alice_mcp,
        json!([{ "capability": "ping", "effect": "allow" }]),
    )
    .await;
    h.post(
        "/bundles",
        json!({
            "slug": "alice-dev",
            "display_name": "Alice Dev",
            "services": [{ "service_id": alice_mcp, "tool_prefix": "a" }],
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    // Non-Admin Bob creates a Service in his Vault and grants Alice's Agent access to it.
    h.cookie = bob_cookie.clone();
    let bob_http = id_of(
        &h.create_service(
            &bob_vault,
            json!({
                "slug": "bob-api",
                "display_name": "Bob API",
                "service_kind": "http_upstream",
                "upstream_url": "https://bob.example.test",
                "auth_mode": "none",
            }),
        )
        .await,
    );
    h.grant(
        &alice_agent,
        &bob_http,
        json!([{ "capability": "GET /v1/items", "effect": "deny" }]),
    )
    .await;

    // Carol's Agent invokes Bob's Service (cross-owner Grant), plus Carol's own Service and Bundle.
    h.as_agent(
        Method::GET,
        "/proxy/u/bob/personal/bob-api/v1/items",
        &alice_bearer,
        None,
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    h.as_agent(
        Method::GET,
        "/proxy/personal/alice-api/v1/items",
        &alice_bearer,
        None,
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    h.mcp(
        "/mcp/bundles/alice-dev",
        &alice_bearer,
        rpc(1, "tools/list", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::OK);

    // 1. Bob (non-Admin Vault owner) sees the Audit Event on his Vault, with foreign token fields nulled,
    // and filtering by Alice's `agent_token_id` returns empty.
    let bob_unfiltered = h
        .req_with_cookie(Method::GET, "/audit?limit=50", None, bob_cookie.as_deref())
        .await
        .expect_status(StatusCode::OK);
    let bob_proxy_events: Vec<&Value> = bob_unfiltered["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event_type"] == "http.proxy_call")
        .collect();
    assert_eq!(bob_proxy_events.len(), 1);
    assert_eq!(bob_proxy_events[0]["actor_id"], alice_agent);
    assert_eq!(bob_proxy_events[0]["vault_id"], bob_vault);
    assert_eq!(bob_proxy_events[0]["service_id"], bob_http);
    assert_eq!(bob_proxy_events[0]["agent_token_id"], Value::Null);
    assert_eq!(bob_proxy_events[0]["agent_token_prefix"], Value::Null);
    assert_eq!(bob_proxy_events[0]["agent_token_label"], Value::Null);

    let bob_filtered = h
        .req_with_cookie(
            Method::GET,
            &format!("/audit?agent_token_id={alice_tok_id}"),
            None,
            bob_cookie.as_deref(),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bob_filtered["events"], json!([]));

    // 2. Carol (non-Admin Agent owner) sees full token attribution on her own Vault & Bundle events.
    let alice_filtered = h
        .req_with_cookie(
            Method::GET,
            &format!("/audit?agent_token_id={alice_tok_id}"),
            None,
            carol_cookie.as_deref(),
        )
        .await
        .expect_status(StatusCode::OK);
    let alice_events = alice_filtered["events"].as_array().unwrap();
    assert_eq!(alice_events.len(), 2);
    for ev in alice_events {
        assert_ne!(ev["vault_id"], bob_vault);
        assert_eq!(ev["agent_token_id"], alice_tok_id);
        assert_eq!(ev["agent_token_prefix"], alice_tok_prefix);
        assert_eq!(ev["agent_token_label"], "codex");
    }

    // 3. Admin User sees full token attribution across ALL 3 events, and hash chain verifies intact.
    h.cookie = admin_cookie;
    let admin_filtered = h
        .get(&format!("/audit?agent_token_id={alice_tok_id}"))
        .await
        .expect_status(StatusCode::OK);
    let admin_events = admin_filtered["events"].as_array().unwrap();
    assert_eq!(admin_events.len(), 3);
    assert!(admin_events.iter().any(|e| e["vault_id"] == bob_vault));
    for ev in admin_events {
        assert_eq!(ev["agent_token_id"], alice_tok_id);
        assert_eq!(ev["agent_token_prefix"], alice_tok_prefix);
        assert_eq!(ev["agent_token_label"], "codex");
    }
    h.assert_audit_valid().await;
}
