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

/// `mast` without the environment, cached sessions or terminal of whoever runs the tests.
fn mast_command(base: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mast"));
    cmd.args(args)
        .env("MAST_URL", base)
        .env("MAST_SESSION_FILE", "/nonexistent/mast-test/sessions.json");
    for name in [
        "MAST_USERNAME",
        "MAST_PASSWORD",
        "MAST_TOTP_CODE",
        "MAST_SESSION_COOKIE",
        "MAST_SESSION_URL",
    ] {
        cmd.env_remove(name);
    }
    // SAFETY: `setsid` is async-signal-safe. Without a terminal, prompts fail instead of waiting.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd
}

async fn run_mast(base: &str, args: &[&str], extra_env: &[(&str, &str)]) -> (String, String) {
    let mut cmd = mast_command(base, args);
    cmd.env("MAST_USERNAME", ADMIN_USER)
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
    let out = mast_command(base, args)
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

/// A manifest granting `bot` on `personal/api`, which it leaves as it is, a new policy.
fn manifest_file() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mast-race-{}.json", mast_core::VaultId::new()));
    let manifest = json!({"services": [{
        "vault": "personal", "slug": "api", "display_name": "API",
        "service_kind": "http_upstream", "auth_mode": "none",
        "upstream_url": "https://api.example.test"
    }], "grants": [{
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_set_curated_presets_and_destructive_ask_against_2026_07_28_upstream() {
    use axum::response::IntoResponse;
    let handler = |headers: http::HeaderMap, body: String| async move {
        let rpc: Value = serde_json::from_str(&body).unwrap_or_default();
        let method = rpc["method"].as_str().unwrap_or_default();
        let result = match method {
            // Pure MCP 2026-07-28 stateless upstream: rejects legacy `initialize`, serves `server/discover`.
            "initialize" => {
                return (
                    http::StatusCode::BAD_REQUEST,
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": rpc["id"],
                        "error": {
                            "code": -32022,
                            "message": "Unsupported protocol version",
                            "data": {"supported": ["2026-07-28"]},
                        }
                    })),
                )
                    .into_response();
            }
            "server/discover" => json!({
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}},
                "ttlMs": 60_000,
                "cacheScope": "public",
            }),
            "tools/list" => {
                assert_eq!(
                    headers
                        .get("mcp-protocol-version")
                        .and_then(|v| v.to_str().ok()),
                    Some("2026-07-28")
                );
                json!({
                    "tools": [
                        {"name": "find-tasks", "annotations": {"readOnlyHint": true, "destructiveHint": false}},
                        {"name": "user-info"},
                        {"name": "update-tasks", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
                        {"name": "complete-tasks", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
                        {"name": "delete-object", "annotations": {"readOnlyHint": false, "destructiveHint": true}},
                        {"name": "*"},
                    ]
                })
            }
            _ => return http::StatusCode::ACCEPTED.into_response(),
        };
        (
            [("mcp-protocol-version", "2026-07-28")],
            axum::Json(json!({"jsonrpc": "2.0", "id": rpc["id"], "result": result})),
        )
            .into_response()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(axum::routing::post(handler));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (base, _server) = start_server().await;
    run_mast(
        &base,
        &["agent", "create", "--slug", "bot", "--name", "Bot"],
        &[],
    )
    .await;
    run_mast(
        &base,
        &[
            "service",
            "add",
            "--vault",
            "personal",
            "--slug",
            "api",
            "--name",
            "Todoist",
            "--kind",
            "mcp_remote",
            "--auth-mode",
            "none",
            "--upstream-url",
            &url,
        ],
        &[],
    )
    .await;
    run_mast(
        &base,
        &["service", "sync-tools", "--vault", "personal", "api"],
        &[],
    )
    .await;

    // 1. Fail-closed CLI validation on unknown presets or bad `--destructive` combinations.
    for (bad, expected) in [
        (&["--preset", "unknown-service"][..], "todoist"),
        (
            &["--preset", "read-ask", "--destructive", "allow"][..],
            "expected deny or ask",
        ),
        (&["--destructive", "ask"][..], "--preset"),
        (
            &["--preset", "read-only", "--destructive", "ask"][..],
            "cannot be used with",
        ),
        (
            &["--preset", "ask-all", "--destructive", "ask"][..],
            "cannot be used with",
        ),
    ] {
        let err = run_mast_err(&base, &grant_args("set", bad)).await;
        assert!(err.contains(expected), "{bad:?}: {err}");
    }

    // 2. `read-ask` defaults to `destructive=deny`, whereas `--destructive ask` maps destructive tools to `ask`.
    let default_plan = run_mast_json(
        &base,
        &grant_args("set", &["--preset", "read-ask", "--dry-run"]),
        &[],
    )
    .await;
    assert_eq!(default_plan["unknown_tool_action"], "deny");
    let default_rules = effects(&json!({"rules": default_plan["rules"]}));
    assert!(default_rules.contains(&"update-tasks=deny".to_string()));
    assert!(default_rules.contains(&"complete-tasks=deny".to_string()));

    let applied_ask = grant_set_reviewed(
        &base,
        &grant_args("set", &["--preset", "read-ask", "--destructive", "ask"]),
    )
    .await;
    assert_eq!(applied_ask["grant"]["unknown_tool_action"], "deny");
    assert_eq!(
        effects(&applied_ask["grant"]),
        [
            "\\\\*=ask",
            "complete-tasks=ask",
            "delete-object=ask",
            "find-tasks=allow",
            "update-tasks=ask",
            "user-info=ask",
        ]
    );

    // 3. Curated `todoist` preset allows `user-info`, asks on routine `destructiveHint: true` edits,
    // and denies `delete-object` while printing the exact effective diff on `--dry-run`.
    let (todoist_preview, _) = run_mast(
        &base,
        &grant_args("set", &["--preset", "todoist", "--dry-run"]),
        &[],
    )
    .await;
    assert!(
        todoist_preview.contains("EFFECTIVE CHANGES")
            && todoist_preview.contains("user-info: ask -> allow")
            && todoist_preview.contains("delete-object: ask -> deny"),
        "{todoist_preview}"
    );
    let applied_todoist =
        grant_set_reviewed(&base, &grant_args("set", &["--preset", "todoist"])).await;
    assert_eq!(applied_todoist["grant"]["unknown_tool_action"], "deny");
    assert_eq!(
        effects(&applied_todoist["grant"]),
        [
            "\\\\*=ask",
            "complete-tasks=ask",
            "delete-object=deny",
            "find-tasks=allow",
            "update-tasks=ask",
            "user-info=allow",
        ]
    );

    // Other curated preset spellings parse and plan cleanly too.
    for preset in ["github", "slack", "google-workspace"] {
        let plan = run_mast_json(
            &base,
            &grant_args("set", &["--preset", preset, "--dry-run"]),
            &[],
        )
        .await;
        assert_eq!(plan["unknown_tool_action"], "deny", "{preset}");
    }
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
        full_args_enc: None,
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 600_000,
        created_at: now_ms(),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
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

/// A manifest for the Service of [`granted_http_service`], reaching `hosts`.
fn hosts_manifest(hosts: &[&str]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mast-hosts-{}.json", mast_core::VaultId::new()));
    let manifest = json!({"services": [{
        "vault": "personal", "slug": "api", "display_name": "API",
        "service_kind": "http_upstream", "auth_mode": "static_bearer",
        "upstream_url": "https://api.example.test", "secret_env": "UNSET_TEST_KEY",
        "allowed_hosts": hosts,
    }]});
    std::fs::write(&path, manifest.to_string()).unwrap();
    path
}

/// Runs `mast` on a terminal of its own, where the User types `answer` once asked. Returns
/// whether it succeeded and what the terminal showed. Fails the test, and leaves nothing
/// running, if `mast` waits for longer than it ever should.
#[cfg(unix)]
async fn run_mast_on_terminal(base: &str, args: &[&str], answer: &'static str) -> (bool, String) {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    const PATIENCE: Duration = Duration::from_secs(30);
    let (mut master, mut slave) = (0, 0);
    let null = std::ptr::null_mut::<libc::c_void>();
    // SAFETY: `openpty` writes two new descriptors, which the `File`s then own.
    let (mut master, slave) = unsafe {
        let made = libc::openpty(
            &mut master,
            &mut slave,
            null.cast(),
            null.cast(),
            null.cast(),
        );
        assert_eq!(made, 0);
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    };
    let mut command = mast_command(base, args);
    command
        .env("MAST_USERNAME", ADMIN_USER)
        .env("MAST_PASSWORD", ADMIN_PASS)
        .stdin(slave.try_clone().unwrap())
        .stdout(std::process::Stdio::null())
        .stderr(slave)
        .kill_on_drop(true);
    let mut child = command.spawn().unwrap();
    // Closes this process's copies of the terminal, so that reading ends with the child.
    drop(command);
    let user = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + PATIENCE;
        let (mut seen, mut buffer, mut answered) = (Vec::new(), [0; 1024], false);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let mut ready = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: passes one valid `pollfd`, whose descriptor `master` keeps open.
            let polled = unsafe { libc::poll(&mut ready, 1, left.as_millis() as libc::c_int) };
            if polled != 1 {
                break;
            }
            let Ok(n @ 1..) = master.read(&mut buffer) else {
                break;
            };
            seen.extend_from_slice(&buffer[..n]);
            if !answered && seen.ends_with(b"[y/N] ") {
                master.write_all(answer.as_bytes()).unwrap();
                answered = true;
            }
        }
        // Returned too: closing it would hang up on a child that is still there.
        (String::from_utf8_lossy(&seen).into_owned(), master)
    });
    let status = tokio::time::timeout(PATIENCE, child.wait()).await;
    if status.is_err() {
        child.kill().await.unwrap();
    }
    let (seen, _master) = user.await.unwrap();
    let Ok(status) = status else {
        panic!("mast {args:?} did not finish; the terminal showed:\n{seen}");
    };
    (status.unwrap().success(), seen)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_says_what_an_edit_costs_before_saving_it() {
    let (base, _server, store) = start_server_with_store().await;
    granted_http_service(&base).await;
    let api = async || {
        run_mast_json(&base, &["service", "list", "--vault", "personal"], &[]).await["services"][0]
            .clone()
    };
    let before = api().await;
    let wider = hosts_manifest(&["api.example.test", "more.example.test"]);
    let apply = ["apply", "-f", wider.to_str().unwrap()];
    let dry_run = [&apply[..], &["--dry-run"]].concat();

    // Reaching a new host is worth a question even if there is nothing to lose.
    let (saved, seen) = run_mast_on_terminal(&base, &apply, "n\n").await;
    assert!(!saved, "{seen}");
    let reaches = "lets it reach a host it cannot reach now";
    assert!(seen.contains(reaches), "{seen}");
    assert!(
        !seen.contains("deletes") && !seen.contains("revokes"),
        "{seen}"
    );
    assert_eq!(api().await, before);

    add_lease(&store).await;
    let plan = run_mast_json(&base, &dry_run, &[]).await;
    let impact = json!({
        "service_revision": before["service_revision"],
        "hosts_widened": true,
        "credentials_invalidated": false,
        "invalidated_credential_kinds": [],
        "oauth_client_cleared": false,
        "oauth_client_secret_cleared": false,
        "oauth_flows_cleared": false,
        "discovered_tools_cleared": false,
        "active_leases_revoked": 1,
        "pending_approvals_expired": 1,
    });
    let edit = json!({"service": "personal/api", "changes": ["allowed_hosts"], "impact": impact});
    let mut planned = edit.clone();
    planned["action"] = json!("update");
    assert_eq!(plan, json!({"dry_run": true, "services": [planned]}));
    let (shown, _) = run_mast(&base, &dry_run, &[]).await;
    let costs = [
        "update personal/api (allowed_hosts)",
        reaches,
        "revokes 1 active Lease",
        "expires 1 pending Approval Request",
    ];
    assert!(costs.iter().all(|cost| shown.contains(cost)), "{shown}");
    assert!(shown.contains("nothing was saved"), "{shown}");

    let (saved, seen) = run_mast_on_terminal(&base, &apply, "n\n").await;
    assert!(!saved, "{seen}");
    assert!(costs.iter().all(|cost| seen.contains(cost)), "{seen}");
    assert!(seen.contains("nothing was saved"), "{seen}");
    assert_eq!(api().await, before, "neither looking nor declining saves");

    let (saved, seen) = run_mast_on_terminal(&base, &apply, "y\n").await;
    assert!(saved, "{seen}");
    let after = api().await;
    let hosts = json!(["api.example.test", "more.example.test"]);
    assert_eq!(after["allowed_hosts"], hosts);

    // Applied again there is nothing to do, and narrowing costs nothing, so nobody is asked.
    let plan = run_mast_json(&base, &dry_run, &[]).await;
    assert_eq!(plan["services"][0]["action"], "none");
    let narrower = hosts_manifest(&["api.example.test"]);
    let apply = ["apply", "-f", narrower.to_str().unwrap()];
    let (saved, seen) = run_mast_on_terminal(&base, &apply, "n\n").await;
    assert!(saved, "{seen}");
    assert!(!seen.contains("warning"), "{seen}");

    // `--yes`, and running without a terminal, warn without asking.
    add_lease(&store).await;
    let apply = ["apply", "-f", wider.to_str().unwrap(), "--yes"];
    let (saved, seen) = run_mast_on_terminal(&base, &apply, "").await;
    assert!(saved, "{seen}");
    assert!(seen.contains("revokes 1 active Lease"), "{seen}");
    assert!(!seen.contains("[y/N]"), "{seen}");
    run_mast(&base, &["apply", "-f", narrower.to_str().unwrap()], &[]).await;
    add_lease(&store).await;
    let apply = ["apply", "-f", wider.to_str().unwrap(), "--json"];
    let (stdout, stderr) = run_mast(&base, &apply, &[]).await;
    let summary: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        summary["service_edits"][0]["impact"]["active_leases_revoked"],
        1
    );
    assert!(stderr.contains("revokes 1 active Lease"), "{stderr}");
    for file in [wider, narrower] {
        std::fs::remove_file(file).unwrap();
    }
}

/// `has_credential` is about OAuth tokens here, so only the server can tell what is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_names_each_kind_of_credential_an_edit_deletes() {
    let (base, _server) = start_server().await;
    let add = "service add --vault personal --slug api --name API --kind http_upstream \
               --auth-mode oauth21 --upstream-url https://api.example.test \
               --login-username user --login-password-env LOGIN_PASSWORD";
    let add: Vec<_> = add.split_whitespace().collect();
    let created = run_mast_json(&base, &add, &[("LOGIN_PASSWORD", SECRET_API_TOKEN)]).await;
    assert_eq!(created["service"]["has_credential"], false);
    let manifest = hosts_manifest(&["api.example.test", "more.example.test"]);
    let apply = ["apply", "-f", manifest.to_str().unwrap()];
    let dry_run = [&apply[..], &["--dry-run"]].concat();
    let plan = run_mast_json(&base, &dry_run, &[]).await;
    let impact = &plan["services"][0]["impact"];
    assert_eq!(
        impact["invalidated_credential_kinds"],
        json!(["generic_login"])
    );
    let (shown, _) = run_mast(&base, &dry_run, &[]).await;
    assert!(
        shown.contains("deletes its stored generic login"),
        "{shown}"
    );
    assert!(!shown.contains("OAuth"), "{shown}");
    // Without a terminal it is a warning.
    let (_, warned) = run_mast(&base, &apply, &[]).await;
    assert!(
        warned.contains("deletes its stored generic login"),
        "{warned}"
    );
    std::fs::remove_file(manifest).unwrap();
}

/// The Service `api` has an OAuth client with a secret and nothing else to lose.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_asks_before_an_oauth_client_loses_its_secret() {
    let (base, _server) = start_server().await;
    let add = "service add --vault personal --slug api --name API --kind http_upstream \
               --auth-mode oauth21 --upstream-url https://api.example.test \
               --oauth-client-id-env CLIENT_ID --oauth-client-secret-env CLIENT_SECRET \
               --oauth-authorize-url https://auth.example.test/authorize \
               --oauth-token-url https://auth.example.test/token";
    let add: Vec<_> = add.split_whitespace().collect();
    let env = [("CLIENT_ID", "cid"), ("CLIENT_SECRET", SECRET_API_TOKEN)];
    run_mast(&base, &add, &env).await;
    let has_secret = async || {
        let listed = run_mast_json(&base, &["service", "list", "--vault", "personal"], &[]).await;
        listed["services"][0]["oauth_client"]["has_client_secret"].clone()
    };
    assert_eq!(has_secret().await, true);
    // The new client has the User's name for an ID, which is in the environment anyway.
    let path = std::env::temp_dir().join(format!("mast-oauth-{}.json", mast_core::VaultId::new()));
    let manifest = json!({"services": [{
        "vault": "personal", "slug": "api", "display_name": "API",
        "service_kind": "http_upstream", "auth_mode": "oauth21",
        "upstream_url": "https://api.example.test", "oauth_client_id_env": "MAST_USERNAME",
        "oauth_authorize_url": "https://auth.example.test/authorize",
        "oauth_token_url": "https://auth.example.test/token",
    }]});
    std::fs::write(&path, manifest.to_string()).unwrap();
    let apply = ["apply", "-f", path.to_str().unwrap()];
    let plan = run_mast_json(&base, &[&apply[..], &["--dry-run"]].concat(), &[]).await;
    let impact = &plan["services"][0]["impact"];
    assert_eq!(impact["oauth_client_secret_cleared"], true, "{plan}");
    assert_eq!(impact["credentials_invalidated"], false, "{plan}");

    let (saved, seen) = run_mast_on_terminal(&base, &apply, "n\n").await;
    assert!(!saved, "{seen}");
    let warning = "deletes the client secret of its static OAuth client";
    assert!(seen.contains(warning), "{seen}");
    assert_eq!(has_secret().await, true);
    let (saved, seen) = run_mast_on_terminal(&base, &apply, "y\n").await;
    assert!(saved, "{seen}");
    assert_eq!(has_secret().await, false);
    // Now there is no secret to lose.
    let (saved, seen) = run_mast_on_terminal(&base, &apply, "n\n").await;
    assert!(saved, "{seen}");
    assert!(!seen.contains(warning), "{seen}");
    std::fs::remove_file(path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_refuses_a_service_listed_twice_however_its_vault_is_spelled() {
    let (base, _server) = start_server().await;
    let vaults = run_mast_json(&base, &["vault", "list"], &[]).await;
    let id = vaults["vaults"][0]["id"].as_str().unwrap();
    let service = |vault: &str| {
        json!({"vault": vault, "slug": "api", "display_name": "API", "auth_mode": "none",
               "service_kind": "http_upstream", "upstream_url": "https://api.example.test"})
    };
    let path = std::env::temp_dir().join(format!("mast-twice-{}.json", mast_core::VaultId::new()));
    for (first, second) in [("personal", id), ("new", "new"), ("new", " new ")] {
        let manifest = json!({
            "vaults": [{"slug": "new", "display_name": "New"}],
            "services": [service(first), service(second)],
        });
        std::fs::write(&path, manifest.to_string()).unwrap();
        let error = run_mast_err(&base, &["apply", "-f", path.to_str().unwrap()]).await;
        assert!(error.contains("more than once"), "{error}");
        let vaults = run_mast_json(&base, &["vault", "list"], &[]).await;
        assert_eq!(vaults["vaults"].as_array().unwrap().len(), 1);
        assert_eq!(vaults["vaults"][0]["service_count"], 0);
    }
    std::fs::remove_file(path).unwrap();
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

// ---------------------------------------------------------------------------
// `mast login`, `mast logout`, `mast whoami` and session reuse
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod sessions {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Output, Stdio};

    use mast_core::{UserSession, now_ms};
    use mast_store::UserRepo;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    use super::*;

    const PASSWORD_LOGIN: [(&str, &str); 2] =
        [("MAST_USERNAME", ADMIN_USER), ("MAST_PASSWORD", ADMIN_PASS)];
    /// Well-formed session tokens that no server issued.
    const CACHED: &str = "cachedcachedcachedcachedcachedcachedcachedA";
    const NEW: &str = "newnewnewnewnewnewnewnewnewnewnewnewnewnewA";
    const OVERRIDE: &str = "overrideoverrideoverrideoverrideoverrideovA";
    const CREATE_VAULT: [&str; 6] = ["vault", "create", "--slug", "extra", "--name", "Extra"];

    /// A User's machine: a session file and commands that use it.
    struct Machine {
        base: String,
        store: Arc<SqliteStore>,
        dir: PathBuf,
        _server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Machine {
        async fn new() -> Self {
            let (base, server, store) = start_server_with_store().await;
            Self::using(base, server, store)
        }

        /// A machine that talks to a [`mock`] and has a session for it cached.
        async fn with_cached_session(base: &str) -> Self {
            let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
            let m = Self::using(base.to_owned(), tokio::spawn(async {}), store);
            m.cache(CACHED);
            m
        }

        fn using(
            base: String,
            _server: tokio::task::JoinHandle<()>,
            store: Arc<SqliteStore>,
        ) -> Self {
            let dir = std::env::temp_dir().join(format!("mast-cli-{}", mast_core::VaultId::new()));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                base,
                store,
                dir,
                _server,
            }
        }

        fn file(&self) -> PathBuf {
            self.dir.join("sessions.json")
        }

        fn cache(&self, token: &str) {
            write_cache(&self.file(), &self.base, token);
        }

        async fn add_user(&self, username: &str) {
            let admin = self.store.get_user_by_username(ADMIN_USER).await.unwrap();
            let mut user = admin.unwrap();
            user.id = mast_core::UserId::new();
            user.username = username.into();
            self.store.create_user(&user).await.unwrap();
        }

        fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
            let mut cmd = mast_command(&self.base, args);
            cmd.env("MAST_SESSION_FILE", self.file())
                .envs(env.iter().copied());
            cmd
        }

        async fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
            let token = self.token();
            let output = self.command(args, env).output().await.unwrap();
            let text = format!("{output:?}");
            for secret in [Some(ADMIN_PASS.to_owned()), token, self.token()]
                .into_iter()
                .flatten()
            {
                assert!(!text.contains(&secret), "secret leaked by mast {args:?}");
            }
            output
        }

        async fn ok(&self, args: &[&str], env: &[(&str, &str)]) -> String {
            let output = self.run(args, env).await;
            assert!(output.status.success(), "mast {args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap()
        }

        async fn err(&self, args: &[&str], env: &[(&str, &str)]) -> String {
            let output = self.run(args, env).await;
            assert!(!output.status.success(), "mast {args:?}: {output:?}");
            String::from_utf8(output.stderr).unwrap()
        }

        /// The cached session token for this server.
        fn token(&self) -> Option<String> {
            let raw = std::fs::read(self.file()).ok()?;
            let parsed: Value = serde_json::from_slice(&raw).ok()?;
            let token = parsed["sessions"][&self.base]["token"].as_str()?;
            Some(token.to_owned())
        }

        async fn server_session(&self, token: &str) -> Option<UserSession> {
            let hash = mast_server::auth::hash_token(token);
            self.store
                .get_session_by_hash(&hash, now_ms())
                .await
                .unwrap()
        }

        async fn expire_step_up(&self) {
            let session = self.server_session(&self.token().unwrap()).await.unwrap();
            self.store
                .update_session_step_up(&session.id, now_ms() - 3_600_000, "password")
                .await
                .unwrap();
        }

        async fn post(&self, path: &str, body: Value, cookie: &str) -> reqwest::Response {
            reqwest::Client::new()
                .post(format!("{}/api/v1{path}", self.base))
                .header("X-MAST-CSRF", "1")
                .header("Cookie", cookie)
                .json(&body)
                .send()
                .await
                .unwrap()
        }

        /// Signs in the way a browser does and returns its cookie.
        async fn browser(&self) -> String {
            let credentials = json!({ "username": ADMIN_USER, "password": ADMIN_PASS });
            let response = self.post("/auth/login", credentials, "").await;
            let cookie = response.headers()["set-cookie"].to_str().unwrap();
            cookie.split(';').next().unwrap().to_owned()
        }

        /// Runs `mast login --browser` and has a browser `approve` or `deny` it.
        async fn browser_login(
            &self,
            decision: &str,
            env: &[(&str, &str)],
        ) -> (std::process::ExitStatus, String) {
            let mut child = self
                .command(&["login", "--browser"], env)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
            let mut seen = String::new();
            let url = loop {
                let line = lines.next_line().await.unwrap().expect("authorize URL");
                seen.push_str(&line);
                if let Ok(url) = reqwest::Url::parse(line.trim()) {
                    break url;
                }
            };
            // Passkeys do not work on a numeric address.
            let page = self.base.replace("127.0.0.1", "localhost");
            assert!(url.as_str().starts_with(&format!("{page}/cli-login?")));
            let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            let body = json!({ "login_id": query["id"], "user_code": query["code"] });
            let browser = self.browser().await;
            let shown = self.post("/auth/cli/inspect", body.clone(), &browser).await;
            let shown: Value = shown.json().await.unwrap();
            let mut body = body;
            body["consent_token"] = shown["consent_token"].clone();
            let path = format!("/auth/cli/{decision}");
            let decided = self.post(&path, body, &browser).await;
            assert!(decided.status().is_success(), "{decided:?}");
            while let Some(line) = lines.next_line().await.unwrap() {
                seen.push_str(&line);
                seen.push('\n');
            }
            assert!(seen.contains(&query["code"]), "{seen}");
            let mut stdout = String::new();
            let mut pipe = child.stdout.take().unwrap();
            pipe.read_to_string(&mut stdout).await.unwrap();
            seen.push_str(&stdout);
            if let Some(token) = self.token() {
                assert!(!seen.contains(&token));
            }
            (child.wait().await.unwrap(), seen)
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    fn base32_decode(input: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut buffer, mut bits, mut out) = (0u32, 0, Vec::new());
        for byte in input.bytes() {
            let value = ALPHABET.iter().position(|b| *b == byte).unwrap() as u32;
            buffer = (buffer << 5) | value;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        out
    }

    #[tokio::test]
    async fn one_totp_code_signs_in_once_for_many_commands() {
        let m = Machine::new().await;
        let browser = m.browser().await;
        let setup = m.post("/auth/mfa/totp/setup", json!({}), &browser).await;
        let setup: Value = setup.json().await.unwrap();
        let secret = base32_decode(setup["secret_base32"].as_str().unwrap());
        let step = now_ms().div_euclid(30_000);
        let code = |step| mast_crypto::totp_code_for_step(&secret, step);
        let confirm = json!({ "code": code(step - 1) });
        let confirmed = m.post("/auth/mfa/totp/confirm", confirm, &browser).await;
        assert!(confirmed.status().is_success());

        let used = code(step);
        let env = [
            PASSWORD_LOGIN[0],
            PASSWORD_LOGIN[1],
            ("MAST_TOTP_CODE", used.as_str()),
        ];
        m.ok(&["login"], &env).await;
        assert_eq!(mode(&m.file()), 0o600);
        // The code is spent, so these only work by reusing the session.
        for _ in 0..2 {
            m.ok(&["vault", "list"], &env).await;
        }
        m.ok(&CREATE_VAULT, &env).await;
        let replayed = m.err(&["vault", "list", "--fresh-login"], &env).await;
        assert!(replayed.contains("2FA verification failed"), "{replayed}");
        // Without a new code or a terminal there is no way to step up again.
        m.expire_step_up().await;
        let expired = m.err(&CREATE_VAULT, &[]).await;
        assert!(expired.contains("step-up") && expired.contains("mast login"));
        m.ok(&["vault", "list"], &[]).await;
    }

    #[tokio::test]
    async fn login_whoami_and_logout_share_one_session() {
        let m = Machine::new().await;
        let missing = m.err(&["whoami"], &[]).await;
        assert!(missing.contains("run `mast login`"), "{missing}");
        let missing = m.err(&["vault", "list"], &[]).await;
        assert!(missing.contains("not logged in to"), "{missing}");

        let login = m.ok(&["login"], &PASSWORD_LOGIN).await;
        assert!(login.contains("as admin (admin)"), "{login}");
        let token = m.token().unwrap();
        let whoami: Value = serde_json::from_str(&m.ok(&["whoami", "--json"], &[]).await).unwrap();
        assert_eq!(whoami["user"]["username"], ADMIN_USER);
        assert_eq!(whoami["user"]["role"], "admin");
        assert_eq!(whoami["url"], m.base.as_str());
        assert_eq!(whoami["step_up_active"], true);
        m.expire_step_up().await;
        let whoami = m.ok(&["whoami"], &[]).await;
        assert!(whoami.contains("step-up: not active"), "{whoami}");

        // Signing in again ends the session it replaces.
        m.ok(&["login"], &PASSWORD_LOGIN).await;
        assert!(m.server_session(&token).await.is_none());
        let token = m.token().unwrap();
        assert!(m.server_session(&token).await.is_some());

        m.ok(&["logout"], &[]).await;
        assert!(m.token().is_none());
        assert!(m.server_session(&token).await.is_none());
        let again = m.ok(&["logout"], &[]).await;
        assert!(again.contains("not logged in"), "{again}");
    }

    #[tokio::test]
    async fn an_expired_step_up_is_renewed_with_the_password_or_explained() {
        let m = Machine::new().await;
        m.ok(&["login"], &PASSWORD_LOGIN).await;
        m.expire_step_up().await;
        let stale = m.err(&CREATE_VAULT, &[]).await;
        assert!(stale.contains("recent step-up"), "{stale}");
        assert!(stale.contains("run `mast login`"), "{stale}");
        m.ok(&CREATE_VAULT, &PASSWORD_LOGIN).await;
    }

    #[tokio::test]
    async fn a_revoked_session_is_forgotten_and_credentials_still_work() {
        let m = Machine::new().await;
        for env in [&[][..], &PASSWORD_LOGIN[..]] {
            m.ok(&["login"], &PASSWORD_LOGIN).await;
            let cookie = format!("mast_session={}", m.token().unwrap());
            m.post("/auth/logout", json!({}), &cookie).await;
            if env.is_empty() {
                let error = m.err(&["vault", "list"], env).await;
                assert!(error.contains("expired or was revoked"), "{error}");
                assert!(error.contains("run `mast login`"), "{error}");
            } else {
                m.ok(&["vault", "list"], env).await;
            }
            assert!(m.token().is_none());
        }
    }

    #[tokio::test]
    async fn another_users_session_is_never_used() {
        let m = Machine::new().await;
        m.ok(&["login"], &PASSWORD_LOGIN).await;
        let error = m.err(&["vault", "list", "--username", "bob"], &[]).await;
        assert!(error.contains("belongs to another User"), "{error}");
        let token = m.token().unwrap();
        let env = [
            ("MAST_SESSION_COOKIE", token.as_str()),
            ("MAST_SESSION_URL", m.base.as_str()),
        ];
        let error = m.err(&["vault", "list", "--username", "bob"], &env).await;
        assert!(error.contains("another User"), "{error}");
    }

    #[tokio::test]
    async fn the_session_cookie_variable_overrides_the_cache_and_stays_signed_in() {
        let m = Machine::new().await;
        let cookie = m.browser().await;
        let token = cookie.strip_prefix("mast_session=").unwrap();
        for value in [&cookie, token] {
            let env = [
                ("MAST_SESSION_COOKIE", value),
                ("MAST_SESSION_URL", m.base.as_str()),
            ];
            m.ok(&["vault", "list"], &env).await;
        }
        assert!(m.server_session(token).await.is_some());
        assert!(!m.file().exists());
        for bad in [
            "A".repeat(43),
            "two words".into(),
            String::new(),
            " ".into(),
        ] {
            let env = [
                ("MAST_SESSION_COOKIE", bad.as_str()),
                ("MAST_SESSION_URL", m.base.as_str()),
                PASSWORD_LOGIN[0],
                PASSWORD_LOGIN[1],
            ];
            let error = m.err(&["vault", "list"], &env).await;
            assert!(error.contains("MAST_SESSION_COOKIE"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_browser_approves_the_login() {
        let m = Machine::new().await;
        let (status, output) = m.browser_login("approve", &[]).await;
        assert!(status.success(), "{output}");
        assert_eq!(mode(&m.file()), 0o600);
        m.ok(&CREATE_VAULT, &[]).await;

        m.expire_step_up().await;
        let stale = m
            .err(&["vault", "create", "--slug", "x", "--name", "X"], &[])
            .await;
        assert!(stale.contains("run `mast login --browser`"), "{stale}");
    }

    #[tokio::test]
    async fn a_browser_denies_the_login() {
        let m = Machine::new().await;
        let (status, output) = m.browser_login("deny", &[]).await;
        assert!(!status.success());
        assert!(output.contains("denied"), "{output}");
        assert!(m.token().is_none());
    }

    #[tokio::test]
    async fn unsafe_session_files_are_refused_and_left_alone() {
        let m = Machine::new().await;
        m.ok(&["login"], &PASSWORD_LOGIN).await;
        let saved = std::fs::read(m.file()).unwrap();
        let commands: [&[&str]; 4] = [&["vault", "list"], &["whoami"], &["login"], &["logout"]];

        std::fs::set_permissions(m.file(), std::fs::Permissions::from_mode(0o640)).unwrap();
        for args in commands {
            let error = m.err(args, &PASSWORD_LOGIN).await;
            assert!(error.contains("others can access"), "{args:?}: {error}");
        }

        let target = m.dir.join("target.json");
        std::fs::rename(m.file(), &target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, m.file()).unwrap();
        for args in commands {
            let error = m.err(args, &PASSWORD_LOGIN).await;
            assert!(error.contains("symbolic link"), "{args:?}: {error}");
        }
        assert!(m.file().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), saved);

        std::fs::remove_file(m.file()).unwrap();
        std::fs::set_permissions(&m.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = m.err(&["login"], &PASSWORD_LOGIN).await;
        assert!(error.contains("must have mode 0700"), "{error}");
    }

    #[tokio::test]
    async fn the_default_location_is_private() {
        let m = Machine::new().await;
        let state = m.dir.join("state");
        std::fs::create_dir_all(state.join("mast")).unwrap();
        std::fs::set_permissions(state.join("mast"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let output = m
            .command(&["login"], &PASSWORD_LOGIN)
            .env_remove("MAST_SESSION_FILE")
            .env("XDG_STATE_HOME", &state)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(mode(&state.join("mast")), 0o700);
        assert_eq!(mode(&state.join("mast/sessions.json")), 0o600);
    }

    fn write_cache(file: &Path, base: &str, token: &str) {
        let session = json!({
            "token": token,
            "username": ADMIN_USER,
            "login_method": "browser",
            "expires_at": now_ms() + 3_600_000,
        });
        let contents = json!({ "version": 1, "sessions": { base: session } });
        std::fs::write(file, contents.to_string()).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    type Requests = Arc<std::sync::Mutex<Vec<String>>>;

    /// A server that answers with `reply(path, body)`, or never if that is `None`, and records
    /// the paths it was asked for.
    async fn mock<F>(reply: F) -> (String, Requests)
    where
        F: Fn(&str, &str) -> Option<axum::response::Response> + Clone + Send + Sync + 'static,
    {
        let requests = Requests::default();
        let seen = requests.clone();
        let app = axum::Router::new().fallback(move |uri: http::Uri, body: String| {
            let path = uri.path().trim_start_matches("/api/v1").to_owned();
            seen.lock().unwrap().push(path.clone());
            let reply = reply(&path, &body);
            async move {
                match reply {
                    Some(reply) => reply,
                    None => std::future::pending().await,
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, requests)
    }

    fn reply(status: u16, body: impl Into<axum::body::Body>) -> axum::response::Response {
        let response = http::Response::builder().status(status);
        response.body(body.into()).unwrap()
    }

    fn with_cookie(
        mut response: axum::response::Response,
        cookie: &str,
    ) -> axum::response::Response {
        let value = cookie.parse().unwrap();
        response.headers_mut().insert("set-cookie", value);
        response
    }

    fn me() -> String {
        json!({
            "user": { "id": "01USER", "username": ADMIN_USER, "role": "admin" },
            "mfa": { "totp_enabled": false, "require_strong_auth": false },
            "step_up_valid_until": now_ms() + 60_000,
        })
        .to_string()
    }

    /// The reply to `/auth/cli/start` on `base`, for a login that expires in `expires_in`.
    fn started(base: &str, expires_in: u64) -> String {
        json!({
            "login_id": "login",
            "user_code": "ABCD-2345",
            "authorize_url": format!("{base}/cli-login?id=login&code=ABCD-2345"),
            "expires_in": expires_in,
            "poll_interval": 1,
        })
        .to_string()
    }

    fn base_of(requests: &std::sync::OnceLock<String>) -> &str {
        requests.get().unwrap()
    }

    #[tokio::test]
    async fn a_blank_username_never_becomes_whoever_is_logged_in() {
        let m = Machine::new().await;
        m.add_user("bob").await;
        m.ok(&["login"], &PASSWORD_LOGIN).await;
        let password = ("MAST_PASSWORD", ADMIN_PASS);

        for blank in ["", "   ", "\t"] {
            let error = m
                .err(&["vault", "list", "--username", blank], &[password])
                .await;
            assert!(error.contains("blank"), "{error}");
            for args in [&["vault", "list"][..], &["whoami"], &["login"]] {
                let env = [password, ("MAST_USERNAME", blank)];
                let error = m.err(args, &env).await;
                assert!(error.contains("blank"), "{args:?}: {error}");
            }
        }

        // Bob's own login, not the cached admin session.
        let bob = [password, ("MAST_USERNAME", "bob")];
        m.ok(&["agent", "create", "--slug", "bobs", "--name", "B"], &bob)
            .await;
        assert!(!m.ok(&["agent", "list"], &[]).await.contains("bobs"));
        let error = m.err(&["agent", "list"], &bob[1..]).await;
        assert!(error.contains("belongs to another User (admin)"), "{error}");
        let error = m.err(&["whoami"], &bob).await;
        assert!(error.contains("belongs to another User (admin)"), "{error}");
        m.ok(&["whoami", "--username", "ADMIN"], &[]).await;
    }

    #[tokio::test]
    async fn invalid_selections_send_nothing() {
        use std::os::unix::ffi::OsStrExt;
        let (base, requests) = mock(|_, _| Some(reply(200, me()))).await;
        let m = Machine::with_cached_session(&base).await;
        let password = ("MAST_PASSWORD", ADMIN_PASS);
        let cookie = ("MAST_SESSION_COOKIE", OVERRIDE);
        let own = ("MAST_SESSION_URL", base.as_str());
        let elsewhere = ("MAST_SESSION_URL", "https://other.example.test");
        for env in [
            &[password, ("MAST_USERNAME", "")][..],
            // An override without, or for another, server.
            &[cookie],
            &[cookie, elsewhere],
            &[cookie, ("MAST_SESSION_URL", "")],
            // Not what a session token looks like: too short, too long, stray bits, padded.
            &[("MAST_SESSION_COOKIE", "a"), own],
            &[("MAST_SESSION_COOKIE", &format!("{OVERRIDE}A")), own],
            &[
                ("MAST_SESSION_COOKIE", &format!("{}B", &OVERRIDE[..42])),
                own,
            ],
            &[("MAST_SESSION_COOKIE", &format!("{OVERRIDE}=")), own],
            &[("MAST_SESSION_COOKIE", "")],
            &[("MAST_SESSION_FILE", "")],
        ] {
            m.err(&["vault", "list"], env).await;
        }
        let mut command = m.command(&["vault", "list"], &PASSWORD_LOGIN);
        let invalid = std::ffi::OsStr::from_bytes(b"token\xff");
        let output = command.env("MAST_SESSION_COOKIE", invalid).output().await;
        let output = output.unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("not valid text"));
        assert_eq!(*requests.lock().unwrap(), [""; 0]);
    }

    #[tokio::test]
    async fn plain_http_is_refused_for_other_machines_by_every_command() {
        let m = Machine::new().await;
        let url = "http://mast.example.test";
        let override_env = [
            PASSWORD_LOGIN[0],
            PASSWORD_LOGIN[1],
            ("MAST_SESSION_COOKIE", OVERRIDE),
            ("MAST_SESSION_URL", url),
        ];
        for args in [
            &["login"][..],
            &["login", "--browser"],
            &["logout"],
            &["whoami"],
            &["vault", "list"],
            &["vault", "list", "--fresh-login"],
        ] {
            let args = [args, &["--url", url]].concat();
            for env in [&PASSWORD_LOGIN[..], &override_env] {
                let error = m.err(&args, env).await;
                assert!(error.contains("must use https://"), "{args:?}: {error}");
            }
        }
    }

    #[tokio::test]
    async fn a_secure_cookie_is_not_accepted_over_http() {
        let (base, requests) = mock(|path, _| {
            let cookie = &format!("mast_session={NEW}; Path=/; Max-Age=60; secure");
            Some(match path {
                "/auth/login" => with_cookie(reply(200, "{}"), cookie),
                _ => reply(200, me()),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        for args in [&["login"][..], &["vault", "list", "--fresh-login"]] {
            let error = m.err(args, &PASSWORD_LOGIN).await;
            assert!(error.contains("https:// address"), "{error}");
        }
        assert_eq!(*requests.lock().unwrap(), ["/auth/login", "/auth/login"]);
        assert_eq!(m.token().unwrap(), CACHED);
    }

    #[tokio::test]
    async fn malformed_identities_are_not_users() {
        let without = |field: &str| {
            let mut value: Value = serde_json::from_str(&me()).unwrap();
            value.as_object_mut().unwrap().remove(field);
            value.to_string()
        };
        let user = |name: &str, role: &str| {
            let mut value: Value = serde_json::from_str(&me()).unwrap();
            value["user"] = json!({ "id": "01USER", "username": name, "role": role });
            value.to_string()
        };
        for body in [
            String::new(),
            "{}".into(),
            "<html>Sign in</html>".into(),
            me()[..20].into(),
            without("mfa"),
            without("user"),
            user("", "admin"),
            user("a\u{1b}[2J", "admin"),
            user(ADMIN_USER, "owner"),
        ] {
            let sent = body.clone();
            let (base, requests) = mock(move |path, _| {
                let cookie = &format!("mast_session={NEW}; Max-Age=60");
                Some(match path {
                    "/auth/login" => with_cookie(reply(200, "{}"), cookie),
                    _ => reply(200, sent.clone()),
                })
            })
            .await;
            let m = Machine::with_cached_session(&base).await;
            for args in [&["whoami", "--json"][..], &["vault", "list"]] {
                m.err(args, &[]).await;
            }
            assert_eq!(*requests.lock().unwrap(), ["/auth/me"; 2], "{body}");
            m.err(&["login"], &PASSWORD_LOGIN).await;
            assert_eq!(m.token().unwrap(), CACHED);
        }
    }

    #[tokio::test]
    async fn apply_saves_nothing_if_an_edit_cannot_be_previewed_and_keeps_its_secret_back() {
        const SECRET: &str = "client-secret-never-previewed";
        let incomplete = json!({ "service_revision": "r", "credentials_invalidated": false });
        let contradictory = json!({
            "service_revision": "r", "hosts_widened": false, "credentials_invalidated": false,
            "invalidated_credential_kinds": ["generic_login"], "oauth_client_cleared": false,
            "oauth_client_secret_cleared": false, "oauth_flows_cleared": false,
            "discovered_tools_cleared": false, "active_leases_revoked": 0,
            "pending_approvals_expired": 0,
        });
        // Complete and free of cost, but not about the Service the CLI had listed.
        let mut moved = contradictory.clone();
        moved["invalidated_credential_kinds"] = json!([]);
        moved["service_revision"] = json!("another");
        for (status, answer) in [
            (
                404,
                r#"{"error":{"code":"not_found","message":"Route not found"}}"#.to_owned(),
            ),
            (200, incomplete.to_string()),
            (200, "{}".to_owned()),
            (200, contradictory.to_string()),
            (200, moved.to_string()),
            (
                409,
                r#"{"error":{"code":"conflict","message":"the Service changed"}}"#.to_owned(),
            ),
        ] {
            let previews = Requests::default();
            let seen = previews.clone();
            let (base, requests) = mock(move |path, body| {
                let vault = json!({ "id": "v1", "slug": "ops", "display_name": "Old",
                                    "unmatched_host_policy": "deny" });
                let service = json!({ "id": "s1", "slug": "api", "auth_mode": "oauth21",
                                      "has_credential": false, "service_revision": "r" });
                Some(match path {
                    "/auth/me" => reply(200, me()),
                    "/vaults" => reply(200, json!({ "vaults": [vault] }).to_string()),
                    "/vaults/v1/services" => {
                        reply(200, json!({ "services": [service] }).to_string())
                    }
                    "/services/s1/edit-preview" => {
                        seen.lock().unwrap().push(body.to_owned());
                        reply(status, answer.clone())
                    }
                    _ => reply(500, "{}"),
                })
            })
            .await;
            let m = Machine::with_cached_session(&base).await;
            let manifest = m.dir.join("manifest.json");
            let wanted = json!({
                "vaults": [{ "slug": "ops", "display_name": "New" }],
                "services": [{
                    "vault": "ops", "slug": "api", "display_name": "API",
                    "service_kind": "http_upstream", "auth_mode": "oauth21",
                    "upstream_url": "https://api.example.test",
                    "oauth_client_id_env": "CLIENT_ID", "oauth_client_secret_env": "CLIENT_SECRET",
                    "oauth_token_auth_method": "basic",
                }],
            });
            std::fs::write(&manifest, wanted.to_string()).unwrap();
            let env = [("CLIENT_ID", "cid"), ("CLIENT_SECRET", SECRET)];
            let args = ["apply", "-f", manifest.to_str().unwrap(), "--yes"];
            let error = m.err(&args, &env).await;
            assert!(!error.contains(SECRET), "the client secret was printed");
            assert!(error.contains("nothing was saved"), "{error}");
            let last = requests.lock().unwrap().last().cloned();
            // Not even the Vault, which the manifest renames.
            assert_eq!(
                last.as_deref(),
                Some("/services/s1/edit-preview"),
                "{error}"
            );
            let sent: Value = serde_json::from_str(&previews.lock().unwrap()[0]).unwrap();
            let client = json!({ "client_id": "cid", "client_secret_withheld": true,
                                 "token_auth_method": "basic" });
            let expected = json!({ "oauth_client": client, "expected_service_revision": "r" });
            assert_eq!(sent, expected);
        }
    }

    /// What is missing from a list gets created, and Vaults are saved before Services. So every
    /// list has to make sense before the first of them is.
    #[tokio::test]
    async fn apply_saves_nothing_if_it_cannot_tell_which_services_exist() {
        let vaults = json!({ "vaults": [{ "id": "v1", "slug": "ops", "display_name": "Old",
                                          "unmatched_host_policy": "deny" }] });
        let service = json!({ "id": "s1", "slug": "api", "service_revision": "r",
                              "auth_mode": "none", "allowed_hosts": [] });
        let services = json!({ "services": [service] });
        let no_slug = json!({ "services": [service, { "id": "s2" }] });
        let no_id = json!({ "vaults": [{ "id": 7, "slug": "ops" }] });
        let none = json!({});
        let (preview, invalid) = ("/services/s1/edit-preview", "sent an invalid list");
        for (vaults, services, last, expected) in [
            // The padded slug is the one that exists, so it is previewed. That is refused here.
            (&vaults, &services, preview, "changed meanwhile"),
            (&vaults, &none, "/vaults/v1/services", invalid),
            (
                &vaults,
                &json!({ "services": null }),
                "/vaults/v1/services",
                invalid,
            ),
            (&vaults, &no_slug, "/vaults/v1/services", invalid),
            (&none, &services, "/vaults", invalid),
            (&no_id, &services, "/vaults", invalid),
        ] {
            let (vaults, services) = (vaults.to_string(), services.to_string());
            let (base, requests) = mock(move |path, _| {
                let conflict = r#"{"error":{"code":"conflict","message":"changed meanwhile"}}"#;
                Some(match path {
                    "/auth/me" => reply(200, me()),
                    "/vaults" => reply(200, vaults.clone()),
                    "/vaults/v1/services" => reply(200, services.clone()),
                    "/services/s1/edit-preview" => reply(409, conflict),
                    _ => reply(200, "{}"),
                })
            })
            .await;
            let m = Machine::with_cached_session(&base).await;
            let manifest = m.dir.join("manifest.json");
            let wanted = json!({
                "vaults": [{ "slug": "ops", "display_name": "New" }],
                "services": [{
                    "vault": "ops", "slug": " api ", "display_name": "API",
                    "service_kind": "http_upstream", "auth_mode": "none",
                    "upstream_url": "https://api.example.test",
                    "allowed_hosts": ["api.example.test"],
                }],
            });
            std::fs::write(&manifest, wanted.to_string()).unwrap();
            let args = ["apply", "-f", manifest.to_str().unwrap(), "--yes"];
            let error = m.err(&args, &[]).await;
            assert!(error.contains(expected), "{error}");
            let seen = requests.lock().unwrap().clone();
            assert_eq!(seen.last().unwrap(), last, "{seen:?}");
            let reads = ["/auth/me", "/vaults", "/vaults/v1/services", preview];
            assert!(
                seen.iter().all(|path| reads.contains(&path.as_str())),
                "{seen:?}"
            );
            // Planning reads `/vaults` once, and again to find the Vault. A POST would be one more.
            let vaults = seen.iter().filter(|path| *path == "/vaults").count();
            assert_eq!(vaults, if last == "/vaults" { 1 } else { 2 }, "{seen:?}");
        }
    }

    #[tokio::test]
    async fn errors_repeat_neither_secrets_nor_control_characters() {
        let (base, _) = mock(|path, body| {
            let message = format!("{CACHED} {body} \u{1b}[2J");
            let error = json!({ "error": { "code": message, "message": message } }).to_string();
            Some(match path {
                "/auth/me" => reply(200, me()),
                _ => reply(500, error),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        let secret = ("MASTER", "vault-master-secret");
        let mut create = CREATE_VAULT.to_vec();
        create.extend(["--master-password-env", "MASTER"]);
        type Env<'a> = &'a [(&'a str, &'a str)];
        let checks: [(&[&str], Env); 5] = [
            (&["vault", "list"], &[]),
            (&create, &[secret]),
            (&["vault", "list", "--fresh-login"], &PASSWORD_LOGIN),
            (&["login"], &PASSWORD_LOGIN),
            (&["logout"], &[]),
        ];
        for (args, env) in checks {
            let output = m.run(args, env).await;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for leak in [CACHED, secret.1, ADMIN_PASS, "\u{1b}"] {
                assert!(!text.contains(leak), "{args:?}: {text}");
            }
        }
        // Creating a Service, with every secret it can have at once.
        let (base, _) = mock(|path, body| {
            let sent = serde_json::from_str::<Value>(body).unwrap_or_default();
            let secrets = [
                &sent["static_secret"]["value"],
                &sent["static_secret"]["cookie_value"],
                &sent["generic_login"]["password"],
                &sent["oauth_client"]["client_secret"],
            ];
            // Each one alone, so that hiding the message because of another proves nothing.
            let repeated = secrets.map(|s| s.as_str().unwrap_or("missing").to_owned());
            let asked = sent["slug"].as_str().unwrap_or("0").parse().unwrap_or(0);
            let message = format!("refused {}", repeated[asked]);
            let vaults = r#"{"vaults":[{"id":"v1","slug":"v"}]}"#;
            Some(match path {
                "/auth/me" => reply(200, me()),
                "/vaults" => reply(200, vaults),
                // `apply` lists the Services first.
                "/vaults/v1/services" if body.is_empty() => reply(200, r#"{"services":[]}"#),
                "/vaults/v1/services" => reply(
                    422,
                    json!({ "error": { "code": "validation_error", "message": message } })
                        .to_string(),
                ),
                _ => reply(500, "{}"),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        let env = [
            ("VALUE", "static-value"),
            ("COOKIE", "cookie-value"),
            ("LOGIN", "login-password"),
            ("CLIENT_ID", "cid"),
            ("CLIENT_SECRET", "oauth-secret"),
        ];
        for which in 0..4 {
            let wanted = json!({ "services": [{
                "vault": "v", "slug": which.to_string(), "display_name": "S",
                "service_kind": "http_upstream", "auth_mode": "oauth21",
                "upstream_url": "https://api.example.test", "secret_env": "VALUE",
                "cookie_value_env": "COOKIE", "login_username": "user",
                "login_password_env": "LOGIN", "oauth_client_id_env": "CLIENT_ID",
                "oauth_client_secret_env": "CLIENT_SECRET",
            }] });
            let manifest = m.dir.join("services.json");
            std::fs::write(&manifest, wanted.to_string()).unwrap();
            let add = format!(
                "service add --vault v --slug {which} --name S --kind http_upstream \
                 --auth-mode oauth21 --upstream-url https://api.example.test \
                 --secret-env VALUE --cookie-value-env COOKIE --login-username user \
                 --login-password-env LOGIN --oauth-client-id-env CLIENT_ID \
                 --oauth-client-secret-env CLIENT_SECRET"
            );
            let add: Vec<_> = add.split_whitespace().collect();
            for args in [&add[..], &["apply", "-f", manifest.to_str().unwrap()]] {
                let error = m.err(args, &env).await;
                assert!(error.contains("repeated a secret"), "{args:?}: {error}");
                for (name, secret) in env.iter().filter(|(name, _)| *name != "CLIENT_ID") {
                    assert!(!error.contains(secret), "{name} was printed");
                }
            }
        }
        for url in [
            "https://user:url-secret@mast.example.test:bad",
            "https://user:url-secret@mast.example.test",
        ] {
            let error = m.err(&["whoami", "--url", url], &[]).await;
            assert!(!error.contains("url-secret"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_browser_login_by_another_user_changes_nothing() {
        let m = Machine::new().await;
        m.add_user("bob").await;
        let bob = [("MAST_USERNAME", "bob"), ("MAST_PASSWORD", ADMIN_PASS)];
        m.ok(&["login"], &bob).await;
        let kept = m.token().unwrap();
        // `browser_login` approves as admin.
        let (status, output) = m.browser_login("approve", &bob[..1]).await;
        assert!(!status.success());
        assert!(
            output.contains("belongs to another User (admin)"),
            "{output}"
        );
        assert_eq!(m.token().unwrap(), kept);
        assert!(m.server_session(&kept).await.is_some());
        m.ok(&["whoami", "--username", "bob"], &[]).await;

        // The rejected session was ended: apart from setup's and the approving browser's,
        // admin has none left.
        let admin = m.store.get_user_by_username(ADMIN_USER).await.unwrap();
        let none = mast_core::SessionId::new();
        let ended = m
            .store
            .delete_other_sessions_for_user(&admin.unwrap().id, &none)
            .await;
        assert_eq!(ended.unwrap(), 2);
    }

    #[tokio::test]
    async fn a_401_forgets_the_session_only_if_the_session_ended() {
        for (ended, replaced) in [(true, false), (false, false), (true, true)] {
            let identified = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let file = Arc::new(std::sync::OnceLock::<(PathBuf, String)>::new());
            let replace = file.clone();
            let (base, _) = mock(move |path, _| {
                use std::sync::atomic::Ordering::SeqCst;
                if path != "/auth/me" {
                    return Some(reply(401, "{}"));
                }
                if identified.fetch_add(1, SeqCst) == 0 || !ended {
                    return Some(reply(200, me()));
                }
                if replaced {
                    let (file, base) = replace.get().unwrap();
                    write_cache(file, base, "newer-token");
                }
                Some(reply(401, "{}"))
            })
            .await;
            let m = Machine::with_cached_session(&base).await;
            file.set((m.file(), base.clone())).unwrap();
            let error = m.err(&["vault", "list"], &[]).await;
            assert_eq!(error.contains("session ended"), ended, "{error}");
            let expected = match (ended, replaced) {
                (false, _) => Some(CACHED),
                (true, true) => Some("newer-token"),
                (true, false) => None,
            };
            assert_eq!(m.token().as_deref(), expected);
        }
    }

    /// Every command that acts on a server, and whether it needs a recent step-up before it
    /// asks for anything else.
    fn remote_commands(manifest: &str) -> Vec<(Vec<&str>, bool)> {
        [
            ("vault list", false),
            ("vault create --slug v --name V", true),
            ("vault unlock v", false),
            ("vault lock v", false),
            ("vault panic-lock", false),
            ("service list --vault v", false),
            ("service add --vault v --slug s --name S", true),
            ("service delete --vault v s", true),
            ("service oauth-start --vault v s", true),
            (
                "service oauth-paste --vault v s --state x --redirect-url http://localhost/",
                true,
            ),
            ("service sync-tools --vault v s", false),
            ("agent list", false),
            ("agent create --slug a --name A", false),
            ("agent mint-token a --label l", true),
            ("grant list", false),
            // Plans first, and asks for a step-up only to save.
            ("grant set --agent a --vault v --service s", false),
            ("grant revoke --agent a --vault v --service s", true),
            ("bundle list", false),
            ("bundle create --slug b --name B --entry v/s=p", true),
        ]
        .into_iter()
        .map(|(command, step_up)| (command.split(' ').collect(), step_up))
        .chain([
            (vec!["apply", "-f", manifest], true),
            (vec!["apply", "-f", manifest, "--dry-run"], false),
        ])
        .collect()
    }

    #[tokio::test]
    async fn every_command_ends_exactly_the_session_it_started() {
        let cookie = format!("mast_session={NEW}; Path=/; Max-Age=3600");
        let (base, requests) = mock(move |path, _| {
            Some(match path {
                "/auth/login" => with_cookie(reply(200, "{}"), &cookie),
                "/auth/logout" => reply(204, ""),
                "/auth/me" => reply(200, me()),
                _ => reply(
                    500,
                    r#"{"error":{"code":"internal_error","message":"broken"}}"#,
                ),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        let manifest = manifest_file();
        for (args, _) in remote_commands(manifest.to_str().unwrap()) {
            requests.lock().unwrap().clear();
            let error = m.err(&args, &[]).await;
            assert!(error.contains("broken"), "{args:?}: {error}");
            let seen = requests.lock().unwrap().split_off(0);
            assert_eq!(seen[0], "/auth/me", "{args:?}");
            assert!(!seen.iter().any(|path| path == "/auth/logout"), "{seen:?}");

            let mut fresh = args.clone();
            fresh.push("--fresh-login");
            let error = m.err(&fresh, &PASSWORD_LOGIN).await;
            assert!(error.contains("broken"), "{args:?}: {error}");
            let seen = requests.lock().unwrap().split_off(0);
            assert_eq!(seen[0], "/auth/login", "{args:?}");
            assert_eq!(seen.last().unwrap(), "/auth/logout", "{args:?}");
        }
        std::fs::remove_file(manifest).unwrap();
        assert_eq!(m.token().as_deref(), Some(CACHED));
    }

    #[tokio::test]
    async fn commands_that_need_a_step_up_ask_for_nothing_before_they_have_it() {
        let (base, requests) = mock(|path, _| {
            let mut me: Value = serde_json::from_str(&me()).unwrap();
            me["step_up_valid_until"] = Value::Null;
            Some(match path {
                "/auth/me" => reply(200, me.to_string()),
                _ => reply(500, "{}"),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        let manifest = manifest_file();
        for (args, step_up) in remote_commands(manifest.to_str().unwrap()) {
            requests.lock().unwrap().clear();
            let error = m.err(&args, &[]).await;
            let seen = requests.lock().unwrap().split_off(0);
            assert_eq!(
                error.contains("recent step-up"),
                step_up,
                "{args:?}: {error}"
            );
            assert_eq!(seen == ["/auth/me"], step_up, "{args:?}: {seen:?}");
        }
        std::fs::remove_file(manifest).unwrap();
    }

    #[tokio::test]
    async fn a_server_that_hangs_blocks_neither_logout_nor_the_end_of_a_login() {
        let endless = || {
            let chunk = Ok::<_, std::io::Error>("{");
            let never = futures::StreamExt::chain(
                futures::stream::iter([chunk]),
                futures::stream::pending(),
            );
            reply(200, axum::body::Body::from_stream(never))
        };
        for in_body in [false, true] {
            let address = Arc::new(std::sync::OnceLock::new());
            let own = address.clone();
            let (base, _) = mock(move |path, _| match path {
                "/auth/cli/start" => Some(reply(200, started(base_of(&own), 3))),
                _ => in_body.then(endless),
            })
            .await;
            address.set(base.clone()).unwrap();
            let m = Machine::with_cached_session(&base).await;
            let started = std::time::Instant::now();
            let (logout, login) = tokio::join!(m.command(&["logout"], &[]).output(), async {
                // Its own cache, so that the two do not interfere.
                let other = Machine::with_cached_session(&base).await;
                other.command(&["login", "--browser"], &[]).output().await
            });
            let (logout, login) = (logout.unwrap(), login.unwrap());
            // Allow headroom under parallel CPU load while still catching real hangs.
            assert!(started.elapsed() < Duration::from_secs(30));
            assert!(logout.status.success(), "{logout:?}");
            assert!(m.token().is_none());
            let warning = String::from_utf8_lossy(&logout.stderr);
            assert!(warning.contains("could not confirm"), "{warning}");
            let error = String::from_utf8_lossy(&login.stderr);
            assert!(error.contains("expired before it was approved"), "{error}");
        }
    }

    #[tokio::test]
    async fn only_a_complete_approval_ends_the_wait() {
        let approved = |expires_at: i64, id: &str| {
            json!({
                "status": "approved",
                "user": { "id": id, "username": ADMIN_USER, "role": "admin" },
                "expires_at": expires_at,
            })
            .to_string()
        };
        let pending = r#"{"status":"pending"}"#.to_owned();
        let expiry = now_ms() + 50_000;
        let cases = [
            (pending, "expired before it was approved"),
            ("{}".into(), "invalid login response"),
            (r#"{"status":"approved"}"#.into(), "invalid login response"),
            (approved(now_ms() - 1, "01USER"), "invalid login response"),
            (approved(expiry, "01OTHER"), "not the approving User's"),
            (approved(expiry, "01USER"), ""),
        ];
        for (body, problem) in cases {
            let address = Arc::new(std::sync::OnceLock::new());
            let own = address.clone();
            let (base, _) = mock(move |path, _| {
                Some(match path {
                    "/auth/cli/start" => reply(200, started(base_of(&own), 3)),
                    "/auth/cli/poll" => {
                        let cookie = &format!("mast_session={NEW}; Max-Age=9999");
                        with_cookie(reply(200, body.clone()), cookie)
                    }
                    "/auth/logout" => reply(204, ""),
                    _ => reply(200, me()),
                })
            })
            .await;
            address.set(base.clone()).unwrap();
            let m = Machine::with_cached_session(&base).await;
            let output = m.run(&["login", "--browser", "--json"], &[]).await;
            let stderr = String::from_utf8_lossy(&output.stderr);
            if problem.is_empty() {
                assert_eq!(m.token().unwrap(), NEW);
                let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
                // The server's word, not the cookie's.
                assert_eq!(printed["expires_at"], expiry);
            } else {
                assert!(stderr.contains(problem), "{problem}: {stderr}");
                assert_eq!(m.token().unwrap(), CACHED);
            }
        }
    }

    #[tokio::test]
    async fn malformed_session_cookies_from_a_server_are_not_used() {
        for token in ["a", "", &format!("{NEW}A")] {
            let cookie = format!("mast_session={token}; Max-Age=60");
            let (base, requests) =
                mock(move |_, _| Some(with_cookie(reply(200, "{}"), &cookie))).await;
            let m = Machine::with_cached_session(&base).await;
            for args in [&["login"][..], &["vault", "list", "--fresh-login"]] {
                let error = m.err(args, &PASSWORD_LOGIN).await;
                assert!(error.contains("invalid session cookie"), "{error}");
            }
            assert_eq!(*requests.lock().unwrap(), ["/auth/login"; 2]);
            assert_eq!(m.token().unwrap(), CACHED);
        }
    }

    #[tokio::test]
    async fn spellings_of_one_subpath_share_a_session_and_other_paths_do_not() {
        let (base, requests) = mock(|path, _| {
            Some(match path.ends_with("/auth/me") {
                true => reply(200, me()),
                false => reply(200, r#"{"vaults":[]}"#),
            })
        })
        .await;
        let m = Machine::with_cached_session(&base).await;
        write_cache(&m.file(), &format!("{base}/sub"), CACHED);
        for (url, owner, accepted) in [
            ("/sub", "/sub/", true),
            ("/sub/", "/sub", true),
            ("/sub", "/other", false),
            ("/sub", "", false),
        ] {
            let (url, owner) = (format!("{base}{url}"), format!("{base}{owner}"));
            let env = [
                ("MAST_SESSION_COOKIE", OVERRIDE),
                ("MAST_SESSION_URL", owner.as_str()),
            ];
            let output = m.run(&["vault", "list", "--url", &url], &env).await;
            assert_eq!(output.status.success(), accepted, "{output:?}");
            // The cache, without the override.
            m.ok(&["vault", "list", "--url", &url], &[]).await;
        }
        requests.lock().unwrap().clear();
        let other = format!("{base}/other");
        m.err(&["vault", "list", "--url", &other], &[]).await;
        assert_eq!(*requests.lock().unwrap(), [""; 0]);
    }

    #[tokio::test]
    async fn help_never_prints_the_environment() {
        let m = Machine::new().await;
        let leak = "https://user:help-secret@mast.example.test";
        let env = [
            ("MAST_URL", leak),
            ("MAST_PUBLIC_URL", leak),
            ("MAST_USERNAME", leak),
        ];
        for args in [
            &["login"][..],
            &["logout"],
            &["whoami"],
            &["vault", "list"],
            &["service", "add"],
            &["grant", "set"],
            &["apply"],
            &["serve"],
        ] {
            for flag in ["--help", "-h"] {
                let help = m.ok(&[args, &[flag]].concat(), &env).await;
                assert!(help.contains("[env: MAST_"), "{args:?}: {help}");
                assert!(!help.contains("help-secret"), "{args:?}: {help}");
            }
        }
    }

    #[tokio::test]
    async fn a_linked_state_directory_is_refused() {
        let m = Machine::new().await;
        let (real, link) = (m.dir.join("real"), m.dir.join("link"));
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for args in [&["login"][..], &["vault", "list"], &["logout"]] {
            let mut command = m.command(args, &PASSWORD_LOGIN);
            command
                .env_remove("MAST_SESSION_FILE")
                .env("XDG_STATE_HOME", &link);
            let output = command.output().await.unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success());
            assert!(error.contains("symbolic link"), "{args:?}: {error}");
        }
        assert_eq!(std::fs::read_dir(real).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn the_last_poll_comes_before_the_login_expires() {
        let address = Arc::new(std::sync::OnceLock::new());
        let own = address.clone();
        // Set when the login is issued: how long `mast` takes to start must not count.
        let issued = Arc::new(std::sync::OnceLock::new());
        let (base, requests) = mock(move |path, _| {
            Some(match path {
                "/auth/cli/start" => {
                    issued.set(std::time::Instant::now()).unwrap();
                    // Asks for a pause longer than the login lasts.
                    let mut answer: Value =
                        serde_json::from_str(&started(base_of(&own), 4)).unwrap();
                    answer["poll_interval"] = json!(10);
                    reply(200, answer.to_string())
                }
                "/auth/cli/poll" if issued.get().unwrap().elapsed() < Duration::from_secs(4) => {
                    let approved = json!({
                        "status": "approved",
                        "user": { "id": "01USER", "username": ADMIN_USER, "role": "admin" },
                        "expires_at": now_ms() + 50_000,
                    });
                    let cookie = format!("mast_session={NEW}; Max-Age=50");
                    with_cookie(reply(200, approved.to_string()), &cookie)
                }
                "/auth/me" => reply(200, me()),
                _ => reply(410, "{}"),
            })
        })
        .await;
        address.set(base.clone()).unwrap();
        let m = Machine::with_cached_session(&base).await;
        m.ok(&["login", "--browser"], &[]).await;
        let polls = requests.lock().unwrap();
        assert_eq!(polls.iter().filter(|p| p.ends_with("/poll")).count(), 1);
    }
}

#[tokio::test]
async fn cli_audit_list_filters_by_agent_token_id_and_renders_attribution() {
    let (base, _server) = start_server().await;

    run_mast_json(
        &base,
        &[
            "service",
            "add",
            "--vault",
            "personal",
            "--slug",
            "echo",
            "--name",
            "Echo",
            "--kind",
            "http_upstream",
            "--auth-mode",
            "none",
            "--upstream-url",
            "https://api.example.test",
        ],
        &[],
    )
    .await;
    run_mast_json(
        &base,
        &[
            "agent",
            "create",
            "--slug",
            "workstation-work",
            "--name",
            "Workstation",
        ],
        &[],
    )
    .await;
    let tok_codex = run_mast_json(
        &base,
        &[
            "agent",
            "mint-token",
            "workstation-work",
            "--label",
            "codex",
        ],
        &[],
    )
    .await;
    let tok_claude = run_mast_json(
        &base,
        &[
            "agent",
            "mint-token",
            "workstation-work",
            "--label",
            "claude-code",
        ],
        &[],
    )
    .await;
    grant_set_reviewed(
        &base,
        &[
            "grant",
            "set",
            "--agent",
            "workstation-work",
            "--vault",
            "personal",
            "--service",
            "echo",
            "--rule",
            "GET /api/v1/ping=deny",
        ],
    )
    .await;

    let codex_id = tok_codex["token"]["id"].as_str().unwrap();
    let codex_secret = tok_codex["plaintext_token"].as_str().unwrap();
    let claude_secret = tok_claude["plaintext_token"].as_str().unwrap();

    let client = reqwest::Client::new();
    for secret in [codex_secret, claude_secret] {
        let resp = client
            .get(format!("{base}/proxy/personal/echo/api/v1/ping"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    let filtered =
        run_mast_json(&base, &["audit", "list", "--agent-token-id", codex_id], &[]).await;
    let events = filtered["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "http.proxy_call");
    assert_eq!(events[0]["agent_token_id"], codex_id);
    assert_eq!(events[0]["agent_token_label"], "codex");

    let (human, _) = run_mast(&base, &["audit", "list", "--agent-token-id", codex_id], &[]).await;
    assert!(human.contains("http.proxy_call"), "{human}");
    assert!(human.contains("(codex)"), "{human}");
    assert!(!human.contains("claude-code"), "{human}");
    assert!(!human.contains(codex_secret) && !human.contains(claude_secret));
}
