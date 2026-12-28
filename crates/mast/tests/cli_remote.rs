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
    let (base, handle, _) = start_server_with_store().await;
    (base, handle)
}

async fn start_server_with_store() -> (String, tokio::task::JoinHandle<()>, Arc<SqliteStore>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let mut config = ServerConfig::new(base.clone());
    config.jit_hold = Duration::from_secs(5);
    let state = AppState::new(store.clone(), Key256::generate(), config).unwrap();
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
    (base, handle, store)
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

/// `grant set` the way automation does it: review a dry run, then apply exactly that plan.
async fn grant_set_reviewed(base: &str, args: &[&str]) -> Value {
    let mut dry_run = args.to_vec();
    dry_run.push("--dry-run");
    let plan = run_mast_json(base, &dry_run, &[]).await;
    let mut apply = args.to_vec();
    apply.extend(["--plan-digest", plan["plan_digest"].as_str().unwrap()]);
    run_mast_json(base, &apply, &[]).await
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
    let grant1 = grant_set_reviewed(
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
    )
    .await;
    assert_eq!(grant1["grant"]["rules"].as_array().unwrap().len(), 1);

    let grant2 = grant_set_reviewed(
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

/// Agent `bot` and HTTP Service `api`, with `GET /**` allowed.
async fn granted_http_service(base: &str) {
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
    ] {
        run_mast(base, args, &[]).await;
    }
    grant_set_reviewed(base, &grant_args("set", &["--rule", "GET /**=allow"])).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_grant_set_never_revives_a_revoked_grant() {
    let (base, _server) = start_server().await;
    granted_http_service(&base).await;
    run_mast(&base, &grant_args("revoke", &[]), &[]).await;

    // Even a plan that only denies restores access here, so it says so and needs review.
    let restoring = grant_args(
        "set",
        &["--rule", "GET /**=allow", "--rule", "POST /**=deny"],
    );
    let mut preview = restoring.clone();
    preview.push("--dry-run");
    let (stdout, _) = run_mast(&base, &preview, &[]).await;
    assert!(
        stdout.contains("this Grant is revoked; saving restores it"),
        "{stdout}"
    );
    let error = run_mast_err(&base, &restoring).await;
    assert!(error.contains("restores a revoked Grant"), "{error}");

    let too_long = format!("{}=deny", "x".repeat(257));
    let dry_run = grant_args("set", &["--rule", &too_long, "--dry-run"]);
    let plan = run_mast_json(&base, &dry_run, &[]).await;
    let digest = plan["plan_digest"].as_str().unwrap();
    let invalid = grant_args("set", &["--rule", &too_long, "--plan-digest", digest]);
    let error = run_mast_err(&base, &invalid).await;
    assert!(error.contains("HTTP 422"), "{error}");
    let listed = run_mast_json(&base, &["grant", "list"], &[]).await;
    let grant = &listed["grants"][0];
    assert_eq!(grant["status"], "revoked", "{grant}");
    assert_eq!(grant["rules"][0]["capability"], "GET /**");

    let set = grant_set_reviewed(&base, &restoring).await;
    assert_eq!(set["grant"]["status"], "active", "{set}");

    let error = run_mast_err(&base, &grant_args("set", &["--rule", "x =deny"])).await;
    assert!(error.contains("whitespace"), "{error}");
}

type Requests = Arc<std::sync::Mutex<Vec<String>>>;

/// Forwards to `base`, calling `before_save` once, just before the first Grant write arrives:
/// the moment after the CLI has planned and before the server saves. Records Grant writes.
async fn interposing_proxy<F, Fut>(base: String, before_save: F) -> (String, Requests)
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    use axum::response::IntoResponse;
    let hook = Arc::new(tokio::sync::Mutex::new(Some(before_save)));
    let writes = Requests::default();
    let seen = writes.clone();
    let handler = move |request: axum::extract::Request| {
        let (base, hook, seen) = (base.clone(), hook.clone(), seen.clone());
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let path = parts.uri.path_and_query().unwrap().to_string();
            if path.contains("/grants") && parts.method != http::Method::GET {
                seen.lock().unwrap().push(parts.method.to_string());
                if let Some(hook) = hook.lock().await.take() {
                    hook(base.clone()).await;
                }
            }
            let mut headers = parts.headers;
            headers.remove("host");
            let response = reqwest::Client::new()
                .request(parts.method, format!("{base}{path}"))
                .headers(headers)
                .body(body)
                .send()
                .await
                .unwrap();
            let (status, mut headers) = (response.status(), response.headers().clone());
            headers.remove("transfer-encoding");
            (status, headers, response.bytes().await.unwrap()).into_response()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, writes)
}

/// A manifest granting `bot` on `personal/api` a new policy.
fn manifest_file() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mast-race-{}.json", mast_core::VaultId::new()));
    let manifest = json!({"grants": [{
        "agent": "bot", "vault": "personal", "service": "api",
        "rules": [{"capability": "POST /**", "effect": "allow"}]
    }]});
    std::fs::write(&path, manifest.to_string()).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_while_saving_is_never_undone() {
    let manifest = manifest_file();
    let manifest = manifest.to_str().unwrap();
    let set = grant_args("set", &["--rule", "POST /**=allow"]);
    let revoke = async |base: String| {
        run_mast(&base, &grant_args("revoke", &[]), &[]).await;
    };
    let state =
        async |base: &str| run_mast_json(base, &["grant", "list"], &[]).await["grants"][0].clone();

    for apply in [false, true] {
        // Planned while active, revoked before the save arrives.
        let (base, _server) = start_server().await;
        granted_http_service(&base).await;
        let (proxy, writes) = interposing_proxy(base.clone(), revoke).await;
        let args = if apply {
            vec!["apply", "-f", manifest]
        } else {
            let mut dry_run = set.clone();
            dry_run.push("--dry-run");
            let plan = run_mast_json(&base, &dry_run, &[]).await;
            let digest = plan["plan_digest"].as_str().unwrap().to_owned();
            let mut args = set.clone();
            args.extend(["--plan-digest", digest.leak()]);
            args
        };
        let error = run_mast_err(&proxy, &args).await;
        assert!(error.contains("HTTP 409"), "{error}");
        let grant = state(&base).await;
        assert_eq!(grant["status"], "revoked", "{grant}");
        assert_eq!(grant["rules"][0]["capability"], "GET /**", "{grant}");
        assert_eq!(
            *writes.lock().unwrap(),
            ["PUT"],
            "no separate restore request"
        );

        // Planned while revoked. Before the restore arrives, someone else restores the Grant
        // with their own policy and revokes it again: not the revocation that was reviewed.
        let replace_and_revoke = async |base: String| {
            let set = grant_args("set", &["--rule", "HEAD /**=allow"]);
            grant_set_reviewed(&base, &set).await;
            run_mast(&base, &grant_args("revoke", &[]), &[]).await;
        };
        let (proxy, writes) = interposing_proxy(base.clone(), replace_and_revoke).await;
        let args = if apply {
            let error = run_mast_err(&base, &["apply", "-f", manifest]).await;
            assert!(error.contains("--restore-revoked"), "{error}");
            vec!["apply", "-f", manifest, "--restore-revoked"]
        } else {
            let mut dry_run = set.clone();
            dry_run.push("--dry-run");
            let plan = run_mast_json(&base, &dry_run, &[]).await;
            assert_eq!(plan["restores_revoked_grant"], true);
            let digest = plan["plan_digest"].as_str().unwrap().to_owned();
            let mut args = set.clone();
            args.extend(["--plan-digest", digest.leak()]);
            args
        };
        let error = run_mast_err(&proxy, &args).await;
        assert!(error.contains("HTTP 409"), "{error}");
        let grant = state(&base).await;
        assert_eq!(grant["status"], "revoked", "{grant}");
        assert_eq!(grant["rules"][0]["capability"], "HEAD /**", "{grant}");
        assert_eq!(writes.lock().unwrap().len(), 1);

        // Undisturbed, the same explicit intent works.
        if apply {
            run_mast(&base, &args, &[]).await;
        } else {
            grant_set_reviewed(&base, &set).await;
        }
        assert_eq!(state(&base).await["status"], "active");
    }
    let _ = std::fs::remove_file(manifest);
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
                        json!({"name": "list_limits", "annotations": {"readOnlyHint": true}}),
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

/// `grant_args("set", …)` with the read-ask preset.
fn read_ask<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = grant_args("set", &["--preset", "read-ask"]);
    args.extend(extra);
    args
}

/// A Grant's rules as sorted `capability=effect`.
fn effects(grant: &Value) -> Vec<String> {
    let mut rules: Vec<_> = grant["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| format!("{}={}", r["capability"], r["effect"]).replace('"', ""))
        .collect();
    rules.sort();
    rules
}

/// Agent `bot` and MCP Service `api` in front of [`drifting_mcp_upstream`], not yet synced.
async fn drifting_service(base: &str) {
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
        run_mast(base, args, &[]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_set_presets_preview_and_override() {
    let (base, _server) = start_server().await;
    drifting_service(&base).await;
    let grants = async || run_mast_json(&base, &["grant", "list"], &[]).await["grants"].clone();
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

    // The sync is kept, but Allow rules nobody has seen are not saved.
    let error = run_mast_err(&base, &read_ask(&["--sync"])).await;
    assert!(error.contains("allows calls without approval"), "{error}");
    assert!(error.contains("ALLOW (1)\n  list_limits"), "{error}");
    assert_eq!(grants().await, json!([]));
    let created = grant_set_reviewed(&base, &read_ask(&[])).await;
    assert_eq!(created["grant"]["unknown_tool_action"], "deny");
    assert_eq!(
        effects(&created["grant"]),
        ["delete_card=deny", "list_limits=allow", "send_payment=ask"]
    );

    // A preview writes nothing and cannot act on the terminal.
    let before = grants().await;
    let preview = read_ask(&["--dry-run", "--rule", "delete_*=allow"]);
    let (stdout, _) = run_mast(&base, &preview, &[]).await;
    assert!(stdout.contains("ALLOW (1)\n  list_limits"), "{stdout}");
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
    let replace = read_ask(&["--unknown", "ask", "--rule", "send_payment=deny"]);
    let mut dry_run = replace.clone();
    dry_run.push("--dry-run");
    let (stdout, _) = run_mast(&base, &dry_run, &[]).await;
    assert!(
        stdout.contains("RULES REMOVED (1)\n  send_payment=ask"),
        "{stdout}"
    );
    let set = grant_set_reviewed(&base, &replace).await;
    assert_eq!(
        effects(&set["grant"]),
        ["delete_card=deny", "list_limits=allow", "send_payment=deny"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_set_new_only_fills_what_the_upstream_added() {
    let (base, _server) = start_server().await;
    drifting_service(&base).await;
    let sync = ["service", "sync-tools", "--vault", "personal", "api"];
    run_mast(&base, &sync, &[]).await;
    let grants = async || run_mast_json(&base, &["grant", "list"], &[]).await["grants"].clone();
    let set = read_ask(&["--unknown", "ask", "--rule", "send_payment=deny"]);
    grant_set_reviewed(&base, &set).await;

    // A plan reviewed before the upstream added a tool no longer applies.
    let fill = read_ask(&["--new-only"]);
    let mut dry_run = fill.clone();
    dry_run.push("--dry-run");
    let old = run_mast_json(&base, &dry_run, &[]).await;
    run_mast(
        &base,
        &["service", "sync-tools", "--vault", "personal", "api"],
        &[],
    )
    .await;
    let mut outdated = fill.clone();
    outdated.extend(["--plan-digest", old["plan_digest"].as_str().unwrap()]);
    let before = grants().await;
    let error = run_mast_err(&base, &outdated).await;
    assert!(
        error.contains("changed since that plan was reviewed"),
        "{error}"
    );
    assert_eq!(grants().await, before);

    // Only the new tool gets a rule, and the fallback stays.
    let filled = grant_set_reviewed(&base, &fill).await;
    assert_eq!(
        effects(&filled["grant"]),
        [
            "delete_card=deny",
            "list_limits=allow",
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
    assert!(error.contains("this one is revoked"), "{error}");
    assert_eq!(grants().await, revoked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_only_is_refused_for_http_services() {
    let (base, _server) = start_server().await;
    granted_http_service(&base).await;
    for ask in ["GET /private/**=ask", "GET /**=ask"] {
        grant_set_reviewed(&base, &grant_args("set", &["--rule", ask])).await;
        let before = run_mast_json(&base, &["grant", "list"], &[]).await;
        let fill = grant_args("set", &["--preset", "read-only", "--new-only"]);
        let error = run_mast_err(&base, &fill).await;
        assert!(error.contains("Review a full replacement"), "{error}");
        assert_eq!(run_mast_json(&base, &["grant", "list"], &[]).await, before);
    }
    // The replacement lists the approval requirement it drops.
    let replace = grant_args("set", &["--preset", "read-only", "--dry-run"]);
    let (stdout, _) = run_mast(&base, &replace, &[]).await;
    assert!(
        stdout.contains("RULES REMOVED (1)\n  GET /**=ask"),
        "{stdout}"
    );
}

/// A standing Lease on the only Grant, and whether it is still active.
async fn add_lease(store: &SqliteStore) -> mast_core::EphemeralLease {
    use mast_core::*;
    use mast_store::{ApprovalRepo, GrantListFilter, GrantRepo, ServiceRepo, UserRepo};
    let admin = store
        .get_user_by_username(ADMIN_USER)
        .await
        .unwrap()
        .unwrap();
    let filter = GrantListFilter::default();
    let grants = store
        .list_grants_for_user(&admin.id, &filter)
        .await
        .unwrap();
    let service = store
        .get_service_by_id(&grants[0].service_id)
        .await
        .unwrap()
        .unwrap();
    let approval = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: grants[0].id.clone(),
        agent_id: grants[0].agent_id.clone(),
        service_id: service.id.clone(),
        approver_user_id: admin.id,
        capability: "GET /".into(),
        call_hash: vec![0; 64],
        sanitized_args_json: "{}".into(),
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 600_000,
        created_at: now_ms(),
    };
    let url = service.upstream_url.as_deref();
    store.create_approval_request(&approval, url).await.unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id,
        grant_id: approval.grant_id,
        capability: approval.capability,
        call_hash: None,
        remaining_uses: None,
        expires_at: approval.expires_at,
        revoked_at: None,
        created_at: approval.created_at,
    };
    store.create_lease(&lease, url).await.unwrap();
    lease
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_says_correctly_whether_leases_survive() {
    use mast_store::{ApprovalRepo, GrantRepo};
    let (base, _server, store) = start_server_with_store().await;
    granted_http_service(&base).await;
    let lease = add_lease(&store).await;
    let mut rules = store.list_policy_rules(&lease.grant_id).await.unwrap();
    let set = grant_args("set", &["--rule", "GET /**=allow"]);
    let mut dry_run = set.clone();
    dry_run.push("--dry-run");
    let active = async || {
        let leases =
            store.list_active_leases(&lease.grant_id, &lease.capability, mast_core::now_ms());
        leases.await.unwrap().len()
    };
    for (priority, revokes) in [(100, false), (0, true)] {
        // The same rule as `--rule` writes, but for its priority.
        rules[0].priority = priority;
        store
            .replace_policy_rules(&lease.grant_id, &rules)
            .await
            .unwrap();
        add_lease(&store).await;
        assert_eq!(active().await, 1);
        let plan = run_mast_json(&base, &dry_run, &[]).await;
        assert_eq!(plan["revokes_active_leases"], revokes, "{plan}");
        grant_set_reviewed(&base, &set).await;
        assert_eq!(active().await == 0, revokes, "priority {priority}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_start_accepts_repeated_and_grouped_scopes() {
    let (base, _server) = start_server().await;
    let demo = DemoServers::start(
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
    )
    .await
    .unwrap();
    let url = demo.upstream.mcp_url();
    let mut add = vec!["service", "add", "--vault", "personal", "--slug", "dns"];
    add.extend(["--name", "DNS", "--kind", "mcp_remote", "--auth-mode"]);
    add.extend(["oauth21", "--upstream-url", &url]);
    run_mast_json(&base, &add, &[]).await;

    let start = ["service", "oauth-start", "--vault", "personal", "dns"];
    let cases: [(&[&str], Option<&str>); 4] = [
        (&[], None),
        (&["--scope", "read", "--scope", "write"], Some("read write")),
        (&["--scope", "read write"], Some("read write")),
        (
            &["--scope", " read  write ", "--scope", "admin"],
            Some("read write admin"),
        ),
    ];
    for (flags, expected) in cases {
        let started = run_mast_json(&base, &[&start[..], flags].concat(), &[]).await;
        let url = reqwest::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
        let scope = url.query_pairs().find(|(key, _)| key == "scope");
        assert_eq!(scope.as_ref().map(|(_, v)| &**v), expected, "{flags:?}");
    }
    for (flag, reason) in [
        ("", "blank"),
        ("  ", "blank"),
        ("read\twrite", "control characters"),
        ("read\n", "control characters"),
    ] {
        // A valid flag does not make up for it.
        let flags = ["--scope", "read", "--scope", flag];
        let error = run_mast_err(&base, &[&start[..], &flags].concat()).await;
        assert!(error.contains(reason), "{flag:?}: {error}");
    }
}
