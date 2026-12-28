//! End-to-end integration test for the `mast` remote management CLI
//! (`vault`, `service`, `agent`, `grant`, `bundle`, `apply`) against a live `mast-server`.

use std::sync::Arc;
use std::time::Duration;

use mast_crypto::Key256;
use mast_server::demo::DemoServers;
use mast_server::{AppState, ServerConfig};
use mast_store::SqliteStore;
use serde_json::{Value, json};
use tokio::process::Command;

const ADMIN_USER: &str = "admin";
const ADMIN_PASS: &str = "correct horse battery staple";
const SECRET_API_TOKEN: &str = "super-secret-api-token-never-print";
const SECRET_COOKIE: &str = "super-secret-cookie-never-print";

async fn start_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let mut config = ServerConfig::new(base.clone());
    config.jit_hold = Duration::from_secs(5);
    let state = AppState::new(store, Key256::generate(), config).unwrap();
    let handle = tokio::spawn(async move {
        mast_server::serve(listener, state).await.unwrap();
    });

    // Complete first-run setup via HTTP API.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/auth/setup"))
        .header("X-MAST-CSRF", "1")
        .json(&json!({
            "username": ADMIN_USER,
            "display_name": "Admin",
            "password": ADMIN_PASS,
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "setup failed: {}",
        resp.status()
    );
    (base, handle)
}

async fn run_mast(base: &str, args: &[&str], extra_env: &[(&str, &str)]) -> (String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mast"));
    cmd.args(args)
        .env("MAST_URL", base)
        .env("MAST_USERNAME", ADMIN_USER)
        .env("MAST_PASSWORD", ADMIN_PASS);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().await.expect("spawn mast binary");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "mast {args:?} failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    assert!(
        !stdout.contains(SECRET_API_TOKEN)
            && !stderr.contains(SECRET_API_TOKEN)
            && !stdout.contains(SECRET_COOKIE)
            && !stderr.contains(SECRET_COOKIE)
            && !stdout.contains(ADMIN_PASS)
            && !stderr.contains(ADMIN_PASS),
        "secret leaked into CLI output!"
    );
    (stdout, stderr)
}

/// Runs `mast` expecting it to fail, and returns stderr.
async fn run_mast_err(base: &str, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_mast"))
        .args(args)
        .env("MAST_URL", base)
        .env("MAST_USERNAME", ADMIN_USER)
        .env("MAST_PASSWORD", ADMIN_PASS)
        .output()
        .await
        .expect("spawn mast binary");
    assert!(
        !out.status.success(),
        "mast {args:?} unexpectedly succeeded:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).to_string()
}

async fn run_mast_json(base: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Value {
    let mut full = args.to_vec();
    full.push("--json");
    let (stdout, _) = run_mast(base, &full, extra_env).await;
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{stdout}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_imperative_and_declarative_apply_lifecycle() {
    let (base, _server) = start_server().await;
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ntfy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let demo = DemoServers::start(upstream_listener, ntfy_listener)
        .await
        .unwrap();

    // 1. Vault list + create
    let vaults = run_mast_json(&base, &["vault", "list"], &[]).await;
    assert_eq!(vaults["vaults"][0]["slug"], "personal");

    let created_vault = run_mast_json(
        &base,
        &[
            "vault",
            "create",
            "--slug",
            "ops",
            "--name",
            "Ops",
            "--unmatched-host-policy",
            "passthrough",
        ],
        &[],
    )
    .await;
    assert_eq!(created_vault["vault"]["slug"], "ops");
    assert_eq!(
        created_vault["vault"]["unmatched_host_policy"],
        "passthrough"
    );

    // 2. Service add (http_upstream with env secrets + path_prefix + cookie) & MCP oauth-start
    let http_svc = run_mast_json(
        &base,
        &[
            "service",
            "add",
            "--vault",
            "ops",
            "--slug",
            "echo-api",
            "--name",
            "Echo API",
            "--kind",
            "http_upstream",
            "--auth-mode",
            "static_bearer",
            "--upstream-url",
            "https://api.example.test",
            "--secret-env",
            "TEST_API_KEY",
            "--header-prefix",
            "Bearer ",
            "--cookie-name",
            "sid",
            "--cookie-value-env",
            "TEST_COOKIE",
            "--path-prefix",
            "/v1",
            "--allowed-cidr",
            "100.64.0.1/32",
        ],
        &[
            ("TEST_API_KEY", SECRET_API_TOKEN),
            ("TEST_COOKIE", SECRET_COOKIE),
        ],
    )
    .await;
    assert_eq!(http_svc["service"]["slug"], "echo-api");
    assert_eq!(http_svc["service"]["has_credential"], true);

    let mcp_url = demo.upstream.mcp_url();
    let mcp_svc = run_mast_json(
        &base,
        &[
            "service",
            "add",
            "--vault",
            "personal",
            "--slug",
            "demo-dns",
            "--name",
            "Demo DNS",
            "--kind",
            "mcp_remote",
            "--auth-mode",
            "oauth21",
            "--upstream-url",
            &mcp_url,
        ],
        &[],
    )
    .await;
    assert_eq!(mcp_svc["service"]["slug"], "demo-dns");

    let oauth = run_mast_json(
        &base,
        &["service", "oauth-start", "--vault", "personal", "demo-dns"],
        &[],
    )
    .await;
    assert!(
        oauth["authorize_url"]
            .as_str()
            .unwrap_or("")
            .starts_with("http"),
        "{oauth:?}"
    );
    assert!(!oauth["state"].as_str().unwrap_or("").is_empty());

    // 3. Agent create + mint-token
    let agent = run_mast_json(
        &base,
        &["agent", "create", "--slug", "cli-bot", "--name", "CLI Bot"],
        &[],
    )
    .await;
    assert_eq!(agent["agent"]["slug"], "cli-bot");

    let minted = run_mast_json(
        &base,
        &[
            "agent",
            "mint-token",
            "cli-bot",
            "--label",
            "dev",
            "--expires-days",
            "30",
        ],
        &[],
    )
    .await;
    assert!(
        minted["plaintext_token"]
            .as_str()
            .unwrap_or("")
            .starts_with("mast_ag_"),
        "{minted:?}"
    );

    // 4. Grant set (create + idempotent update)
    let grant1 = run_mast_json(
        &base,
        &[
            "grant",
            "set",
            "--agent",
            "cli-bot",
            "--vault",
            "ops",
            "--service",
            "echo-api",
            "--unknown",
            "deny",
            "--rule",
            "GET /v1/*=allow",
        ],
        &[],
    )
    .await;
    assert_eq!(grant1["grant"]["rules"].as_array().unwrap().len(), 1);

    let grant2 = run_mast_json(
        &base,
        &[
            "grant",
            "set",
            "--agent",
            "cli-bot",
            "--vault",
            "ops",
            "--service",
            "echo-api",
            "--unknown",
            "ask",
            "--rule",
            "GET /v1/*=allow",
            "--rule",
            "DELETE /*=deny",
        ],
        &[],
    )
    .await;
    assert_eq!(grant2["grant"]["id"], grant1["grant"]["id"]);
    assert_eq!(grant2["grant"]["unknown_tool_action"], "ask");
    assert_eq!(grant2["grant"]["rules"].as_array().unwrap().len(), 2);

    // 5. Bundle create
    let bundle = run_mast_json(
        &base,
        &[
            "bundle",
            "create",
            "--slug",
            "work-tools",
            "--name",
            "Work Tools",
            "--entry",
            "personal/demo-dns=dns",
        ],
        &[],
    )
    .await;
    assert_eq!(
        bundle["bundle"]["mcp_endpoint_path"],
        "/mcp/bundles/work-tools"
    );

    // 6. Declarative `mast apply -f` — run twice to verify idempotency and secret hygiene.
    let manifest_path =
        std::env::temp_dir().join(format!("mast-cli-test-{}.json", mast_core::VaultId::new()));
    let manifest = json!({
        "vaults": [
            {
                "slug": "declared",
                "display_name": "Declared Vault",
                "lock_policy": "auto_unlock",
                "unmatched_host_policy": "deny"
            }
        ],
        "services": [
            {
                "vault": "declared",
                "slug": "upstream-api",
                "display_name": "Upstream API",
                "service_kind": "http_upstream",
                "auth_mode": "static_bearer",
                "upstream_url": "https://declared.example.test",
                "secret_env": "TEST_API_KEY",
                "path_prefix": "/api",
                "allowed_hosts": ["declared.example.test", "*.declared.example.test"]
            },
            {
                "vault": "declared",
                "slug": "static-oauth-http",
                "display_name": "Static OAuth HTTP",
                "service_kind": "http_upstream",
                "auth_mode": "oauth21",
                "upstream_url": "https://api.example.test",
                "oauth_client_id_env": "TEST_OAUTH_CID",
                "oauth_client_secret_env": "TEST_OAUTH_CSEC",
                "oauth_scopes": ["read", "offline.access"],
                "oauth_authorize_url": "https://auth.example.test/authorize?access_type=offline&prompt=consent",
                "oauth_token_url": "https://auth.example.test/token",
                "oauth_token_auth_method": "basic"
            },
            {
                "vault": "declared",
                "slug": "remote-mcp",
                "display_name": "Remote MCP",
                "service_kind": "mcp_remote",
                "auth_mode": "oauth21",
                "upstream_url": "https://mcp.example.test/mcp"
            }
        ],
        "agents": [
            {
                "slug": "declared-agent",
                "display_name": "Declared Agent",
                "description": "created via mast apply"
            }
        ],
        "grants": [
            {
                "agent": "declared-agent",
                "vault": "declared",
                "service": "upstream-api",
                "unknown_tool_action": "deny",
                "rules": [
                    { "capability": "GET /api/*", "effect": "allow" }
                ]
            }
        ],
        "bundles": [
            {
                "slug": "declared-bundle",
                "display_name": "Declared Bundle",
                "services": [
                    { "vault": "declared", "service": "remote-mcp", "tool_prefix": "remote" }
                ]
            }
        ]
    });
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let manifest_str = manifest_path.to_string_lossy().to_string();

    let envs = [
        ("TEST_API_KEY", SECRET_API_TOKEN),
        ("TEST_OAUTH_CID", "test-client-id"),
        ("TEST_OAUTH_CSEC", "test-client-secret"),
    ];
    let first = run_mast_json(&base, &["apply", "-f", &manifest_str], &envs).await;
    assert_eq!(first["vaults_created"], 1);
    assert_eq!(first["services_created"], 3);
    assert_eq!(first["agents_created"], 1);
    assert_eq!(first["grants_upserted"], 1);
    assert_eq!(first["bundles_upserted"], 1);
    assert_eq!(
        first["oauth_pending"],
        json!(["declared/static-oauth-http", "declared/remote-mcp"])
    );

    let second = run_mast_json(&base, &["apply", "-f", &manifest_str], &envs).await;
    assert_eq!(second["vaults_created"], 0);
    assert_eq!(second["services_created"], 0);
    assert_eq!(second["services_existing"], 3);
    assert_eq!(second["agents_created"], 0);

    // Updating allowed_hosts in the manifest reconciles existing Services via PATCH.
    let mut updated_manifest = manifest.clone();
    updated_manifest["services"][0]["allowed_hosts"] = json!([
        "declared.example.test",
        "*.declared.example.test",
        "extra.example.test"
    ]);
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&updated_manifest).unwrap(),
    )
    .unwrap();
    let third = run_mast_json(&base, &["apply", "-f", &manifest_str], &envs).await;
    assert_eq!(third["services_updated"], 2); // upstream-api (allowed_hosts) + static-oauth-http (un-enrolled oauth_client)

    let listed = run_mast_json(&base, &["service", "list", "--vault", "declared"], &[]).await;
    let upstream_svc = listed["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["slug"] == "upstream-api")
        .unwrap();
    assert_eq!(
        upstream_svc["allowed_hosts"],
        json!([
            "declared.example.test",
            "*.declared.example.test",
            "extra.example.test"
        ])
    );

    let _ = std::fs::remove_file(&manifest_path);
}

/// `grant <command>` arguments for the `bot` Agent on `personal/api`, plus `extra`.
fn grant_args<'a>(command: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "grant",
        command,
        "--agent",
        "bot",
        "--vault",
        "personal",
        "--service",
        "api",
    ];
    args.extend(extra);
    args
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_grant_set_never_revives_a_revoked_grant() {
    let (base, _server) = start_server().await;
    for args in [
        &["agent", "create", "--slug", "bot", "--name", "Bot"][..],
        &[
            "service",
            "add",
            "--vault",
            "personal",
            "--slug",
            "api",
            "--name",
            "API",
            "--kind",
            "http_upstream",
            "--auth-mode",
            "none",
            "--upstream-url",
            "https://api.example.test",
        ],
        &grant_args("set", &["--rule", "GET /**=allow"]),
        &grant_args("revoke", &[]),
    ] {
        run_mast(&base, args, &[]).await;
    }

    let too_long = format!("{}=allow", "x".repeat(257));
    let error = run_mast_err(&base, &grant_args("set", &["--rule", &too_long])).await;
    assert!(error.contains("HTTP 422"), "{error}");
    let listed = run_mast_json(&base, &["grant", "list"], &[]).await;
    let grant = &listed["grants"][0];
    assert!(!grant["revoked_at"].is_null(), "{grant}");
    assert_eq!(grant["rules"][0]["capability"], "GET /**");

    // Once the new policy is saved, `grant set` restores the Grant as before.
    let set = run_mast_json(
        &base,
        &grant_args("set", &["--rule", "GET /v1/**=allow"]),
        &[],
    )
    .await;
    assert!(set["grant"]["revoked_at"].is_null(), "{set}");
    assert_eq!(set["grant"]["rules"][0]["capability"], "GET /v1/**");
}

/// An MCP server whose first catalog lets a hostile name try to rewrite the terminal, and
/// whose later ones add a tool.
async fn drifting_mcp_upstream() -> String {
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let syncs = Arc::new(AtomicUsize::new(0));
    let handler = move |body: String| {
        let syncs = syncs.clone();
        async move {
            let rpc: Value = serde_json::from_str(&body).unwrap_or_default();
            let result = match rpc["method"].as_str().unwrap_or_default() {
                "initialize" => json!({"protocolVersion": "2025-03-26", "capabilities": {}}),
                "tools/list" => {
                    let mut tools = vec![
                        json!({"name": "list_cards", "annotations": {"readOnlyHint": true}}),
                        json!({"name": "send_payment", "annotations": {"readOnlyHint": false}}),
                        json!({"name": "delete_card"}),
                        json!({"name": "list_x\u{1b}[2K\u{9b}\u{202e}"}),
                    ];
                    if syncs.fetch_add(1, Ordering::SeqCst) > 0 {
                        tools.push(json!({"name": "list_new"}));
                    }
                    json!({ "tools": tools })
                }
                _ => return http::StatusCode::ACCEPTED.into_response(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_set_presets_preview_override_and_fill_drift() {
    let (base, _server) = start_server().await;
    let url = drifting_mcp_upstream().await;
    for args in [
        &["agent", "create", "--slug", "bot", "--name", "Bot"][..],
        &[
            "service",
            "add",
            "--vault",
            "personal",
            "--slug",
            "api",
            "--name",
            "API",
            "--kind",
            "mcp_remote",
            "--auth-mode",
            "none",
            "--upstream-url",
            &url,
        ],
    ] {
        run_mast(&base, args, &[]).await;
    }
    let grants = async || run_mast_json(&base, &["grant", "list"], &[]).await["grants"].clone();
    let read_ask = |extra: &[&'static str]| {
        let mut args = grant_args("set", &["--preset", "read-ask"]);
        args.extend(extra);
        args
    };

    // Nothing to go on yet, and flags that contradict each other.
    for (extra, expected) in [
        (&[][..], "sync tools first"),
        (&["--sync", "--dry-run"], "cannot be used with"),
        (&["--new-only"], "there is none"),
    ] {
        let error = run_mast_err(&base, &read_ask(extra)).await;
        assert!(error.contains(expected), "{error}");
    }
    let error = run_mast_err(&base, &grant_args("set", &["--new-only"])).await;
    assert!(error.contains("--preset"), "{error}");
    assert_eq!(grants().await, json!([]));

    let created = run_mast_json(&base, &read_ask(&["--sync"]), &[]).await;
    assert_eq!(created["grant"]["unknown_tool_action"], "deny");
    let effects = |grant: &Value| -> Vec<String> {
        let mut rules: Vec<_> = grant["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| format!("{}={}", r["capability"], r["effect"]).replace('"', ""))
            .collect();
        rules.sort();
        rules
    };
    assert_eq!(
        effects(&created["grant"]),
        ["delete_card=deny", "list_cards=allow", "send_payment=ask"]
    );

    // A preview writes nothing and cannot act on the terminal.
    let before = grants().await;
    let preview = read_ask(&["--dry-run", "--rule", "delete_*=allow"]);
    let (stdout, _) = run_mast(&base, &preview, &[]).await;
    assert!(stdout.contains("ALLOW (1)\n  list_cards"), "{stdout}");
    assert!(
        stdout.contains("judged destructive by name only"),
        "{stdout}"
    );
    assert!(stdout.contains("delete_card=deny wins"), "{stdout}");
    assert!(
        stdout.contains("list_x\\u{1b}[2K\\u{9b}\\u{202e}"),
        "{stdout}"
    );
    let json = run_mast_json(&base, &preview, &[]).await;
    assert_eq!(json["dry_run"], true);
    let mut raw = preview.clone();
    raw.push("--json");
    let (raw, _) = run_mast(&base, &raw, &[]).await;
    for output in [&stdout, &raw] {
        assert!(!output.contains(['\u{1b}', '\u{9b}', '\u{202e}']));
    }
    assert_eq!(grants().await, before);

    // An override replaces the suggestion for exactly that tool, and says what it displaced.
    let mut set = read_ask(&["--unknown", "ask", "--rule", "send_payment=deny"]);
    set.push("--json");
    let (set, stderr) = run_mast(&base, &set, &[]).await;
    let set: Value = serde_json::from_str(&set).unwrap();
    assert!(
        stderr.contains("replacing existing rule: send_payment=ask"),
        "{stderr}"
    );
    assert_eq!(
        effects(&set["grant"]),
        ["delete_card=deny", "list_cards=allow", "send_payment=deny"]
    );

    // The upstream adds a tool. Only that tool gets a rule, and the fallback stays.
    let filled = run_mast_json(&base, &read_ask(&["--new-only", "--sync"]), &[]).await;
    assert_eq!(
        effects(&filled["grant"]),
        [
            "delete_card=deny",
            "list_cards=allow",
            "list_new=allow",
            "send_payment=deny"
        ]
    );
    assert_eq!(filled["grant"]["unknown_tool_action"], "ask");
    let (listed, _) = run_mast(&base, &["grant", "list"], &[]).await;
    assert!(listed.contains("active uncovered=1"), "{listed}");

    run_mast(&base, &grant_args("revoke", &[]), &[]).await;
    let revoked = grants().await;
    let error = run_mast_err(&base, &read_ask(&["--new-only"])).await;
    assert!(error.contains("revoked"), "{error}");
    assert_eq!(grants().await, revoked);
}
