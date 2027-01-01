//! `mast health`, which the container images run as their health check.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::get;
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::SqliteStore;
use serde_json::{Value, json};
use tokio::process::Command;

struct Outcome {
    success: bool,
    stdout: String,
    stderr: String,
}

async fn health(url: &str, args: &[&str]) -> Outcome {
    let out = Command::new(env!("CARGO_BIN_EXE_mast"))
        .arg("health")
        .args(args)
        .env("MAST_URL", url)
        .output()
        .await
        .unwrap();
    Outcome {
        success: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

/// Serves `router` on a free loopback port and returns its base URL.
async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    base
}

async fn serve_health(status: StatusCode, body: &'static str) -> String {
    serve(Router::new().route("/api/v1/health", get(move || async move { (status, body) }))).await
}

#[tokio::test]
async fn a_running_server_is_healthy_before_setup_and_without_a_login() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let state = AppState::new(store, Key256::generate(), ServerConfig::new(base.clone())).unwrap();
    tokio::spawn(async move { mast_server::serve(listener, state).await.unwrap() });

    let plain = health(&base, &[]).await;
    assert!(plain.success, "{}", plain.stderr);
    assert!(plain.stdout.contains("is healthy"), "{}", plain.stdout);

    // `--url` overrides MAST_URL.
    let json = health("http://127.0.0.1:1", &["--url", &base, "--json"]).await;
    assert!(json.success, "{}", json.stderr);
    assert_eq!(
        serde_json::from_str::<Value>(&json.stdout).unwrap(),
        json!({ "status": "ok", "url": base, "version": env!("CARGO_PKG_VERSION") })
    );
}

#[tokio::test]
async fn anything_but_200_with_status_ok_is_unhealthy_and_never_echoed() {
    for (status, body, expected) in [
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"status":"ok","note":"leak-me"}"#,
            "HTTP 503",
        ),
        (
            StatusCode::CREATED,
            r#"{"status":"ok","note":"leak-me"}"#,
            "HTTP 201",
        ),
        (
            StatusCode::OK,
            r#"{"status":"leak-me"}"#,
            "status is not \"ok\"",
        ),
        (StatusCode::OK, r#"["leak-me"]"#, "status is not \"ok\""),
        (StatusCode::OK, "leak-me", "did not return a MAST health"),
    ] {
        let base = serve_health(status, body).await;
        for args in [&[][..], &["--json"]] {
            let out = health(&base, args).await;
            assert!(!out.success, "{status} {body}");
            assert!(out.stdout.is_empty(), "{status} {body}");
            assert!(out.stderr.contains(expected), "{}", out.stderr);
            assert!(!out.stderr.contains("leak-me"), "{status} {body}");
        }
    }
}

#[tokio::test]
async fn a_path_prefix_is_probed_but_never_printed() {
    const BODY: &str = r#"{"status":"ok","version":"1.2.3"}"#;
    let origin = serve(
        Router::new()
            .route("/good/leak-me/api/v1/health", get(|| async { BODY }))
            .route(
                "/garbled/leak-me/api/v1/health",
                get(|| async { "not JSON" }),
            )
            .route(
                "/down/leak-me/api/v1/health",
                get(|| async { r#"{"status":"down"}"# }),
            )
            .route(
                "/slow/leak-me/api/v1/health",
                get(|| async { tokio::time::sleep(Duration::from_secs(60)).await }),
            ),
    )
    .await;
    for (base, expected) in [
        (format!("{origin}/good/leak-me"), None),
        (format!("{origin}/missing/leak-me"), Some("HTTP 404")),
        (format!("{origin}/garbled/leak-me"), Some("did not return")),
        (format!("{origin}/down/leak-me"), Some("status is not")),
        (format!("{origin}/slow/leak-me"), Some("within 1s")),
        ("http://127.0.0.1:1/leak-me".into(), Some("could not reach")),
    ] {
        for args in [
            &["--timeout-secs", "1"][..],
            &["--timeout-secs=1", "--json"],
        ] {
            let out = health(&base, args).await;
            assert!(
                !out.stdout.contains("leak-me") && !out.stderr.contains("leak-me"),
                "the path prefix was printed"
            );
            assert_eq!(out.success, expected.is_none(), "{}", out.stderr);
            match expected {
                Some(expected) => assert!(out.stderr.contains(expected), "{}", out.stderr),
                None => assert!(out.stdout.contains(&origin), "{}", out.stdout),
            }
        }
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let healthy = serve_health(StatusCode::OK, r#"{"status":"ok"}"#).await;
    let location = format!("{healthy}/api/v1/health");
    let base = serve(Router::new().route(
        "/api/v1/health",
        get(move || async move { (StatusCode::FOUND, [(header::LOCATION, location)]) }),
    ))
    .await;
    let out = health(&base, &[]).await;
    assert!(!out.success);
    assert!(out.stderr.contains("HTTP 302"), "{}", out.stderr);
}

#[tokio::test]
async fn an_unreachable_or_silent_server_is_unhealthy() {
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let out = health(&closed, &[]).await;
    assert!(!out.success);
    assert!(out.stderr.contains("could not reach"), "{}", out.stderr);

    let silent = serve(Router::new().route(
        "/api/v1/health",
        get(|| async { tokio::time::sleep(Duration::from_secs(60)).await }),
    ))
    .await;
    let out = health(&silent, &["--timeout-secs", "1"]).await;
    assert!(!out.success);
    assert!(out.stderr.contains("within 1s"), "{}", out.stderr);
}

#[tokio::test]
async fn credentials_in_the_url_are_refused_without_repeating_them() {
    let out = health("http://user:leak-me@127.0.0.1:8443", &[]).await;
    assert!(!out.success);
    assert!(!out.stderr.contains("leak-me"));
}

#[tokio::test]
async fn debug_logging_does_not_contaminate_health_json_stdout() {
    let base = serve_health(StatusCode::OK, r#"{"status":"ok","version":"1.0.0"}"#).await;
    let out = Command::new(env!("CARGO_BIN_EXE_mast"))
        .args(["health", "--url", &base, "--json"])
        .env("RUST_LOG", "debug")
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({ "status": "ok", "url": base, "version": "1.0.0" })
    );
}
