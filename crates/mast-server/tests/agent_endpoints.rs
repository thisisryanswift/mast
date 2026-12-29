//! The addresses Agents call: how each is named in the Audit log, and what an unknown one
//! answers.

use reqwest::{Method, StatusCode};
use serde_json::json;

mod common;
use common::Harness;

/// Method, path, the route an Audit Event names, and what a missing target is called. Nobody
/// has vouched for what is in such a path, so it can be a misplaced token.
const ENDPOINTS: [(&str, &str, &str, &str); 15] = [
    (
        "POST",
        "/mcp/v/s",
        "/mcp/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "GET",
        "/mcp/v/s/sse",
        "/mcp/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "POST",
        "/mcp/v/s/messages",
        "/mcp/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "POST",
        "/mcp/u/bob/v/s",
        "/mcp/u/{username}/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "GET",
        "/mcp/u/bob/v/s/sse",
        "/mcp/u/{username}/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "POST",
        "/mcp/u/bob/v/s/messages",
        "/mcp/u/{username}/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "POST",
        "/mcp/bundles/b",
        "/mcp/bundles/{bundle}",
        "MCP bundle not found",
    ),
    (
        "POST",
        "/mcp/u/bob/bundles/b",
        "/mcp/u/{username}/bundles/{bundle}",
        "MCP bundle not found",
    ),
    (
        "GET",
        "/proxy/v/s",
        "/proxy/{vault}/{service}",
        "Proxy service not found",
    ),
    (
        "GET",
        "/proxy/v/s/a/b?q=1",
        "/proxy/{vault}/{service}",
        "Proxy service not found",
    ),
    (
        "GET",
        "/proxy/u/bob/v/s",
        "/proxy/u/{username}/{vault}/{service}",
        "Proxy service not found",
    ),
    (
        "GET",
        "/proxy/u/bob/v%20w/s/a",
        "/proxy/u/{username}/{vault}/{service}",
        "Proxy service not found",
    ),
    (
        "POST",
        "/mcp/mast_ag_s3ntinel/s",
        "/mcp/{vault}/{service}",
        "MCP service not found",
    ),
    (
        "POST",
        "/mcp/bundles/s3ntinel",
        "/mcp/bundles/{bundle}",
        "MCP bundle not found",
    ),
    (
        "GET",
        "/proxy/u/s3ntinel/v/s3ntinel/s3ntinel?s3ntinel=1",
        "/proxy/u/{username}/{vault}/{service}",
        "Proxy service not found",
    ),
];

#[tokio::test]
async fn every_endpoint_challenges_strangers_and_hides_what_an_agent_cannot_reach() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let agent = json!({ "slug": "bot", "display_name": "Bot" });
    let agent = h.req(Method::POST, "/agents", Some(agent)).await;
    let minted = h
        .req(
            Method::POST,
            &format!(
                "/agents/{}/tokens",
                agent.body["agent"]["id"].as_str().unwrap()
            ),
            Some(json!({ "label": "test" })),
        )
        .await;
    let token = minted.body["plaintext_token"].as_str().unwrap();

    for (method, path, _, missing) in ENDPOINTS {
        let request = || {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            h.client.request(method, format!("{}{path}", h.base))
        };
        let stranger = request().send().await.unwrap();
        assert_eq!(stranger.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            stranger.headers()["www-authenticate"],
            "Bearer realm=\"mast\"",
            "{path}"
        );
        let known = request().bearer_auth(token).send().await.unwrap();
        assert_eq!(known.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(!known.headers().contains_key("www-authenticate"), "{path}");
        let body: serde_json::Value = known.json().await.unwrap();
        assert_eq!(body["error"]["message"], missing, "{path}");
    }

    let audit = h.req(Method::GET, "/audit?decision=deny", None).await;
    let named: Vec<_> = audit.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .filter(|event| event["event_type"] == "auth.denied")
        .map(|event| event["sanitized_meta"]["path"].as_str().unwrap())
        .collect();
    assert_eq!(named, ENDPOINTS.map(|(_, _, audited, _)| audited));
    assert!(!audit.body.to_string().contains("s3ntinel"));
}

#[tokio::test]
async fn refusals_by_service_id_name_the_route_and_not_the_id() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let sign = json!({ "public_key": "ssh-ed25519 AAAA", "principals": ["deploy"] });
    for (method, action, body) in [
        (Method::GET, "ssh/ca-pubkey", json!({})),
        (Method::POST, "ssh/sign", sign),
        (Method::POST, "secret/checkout", json!({ "reason": "x" })),
    ] {
        let url = format!("{}/api/v1/services/s3ntinel/{action}", h.base);
        let request = h.client.request(method, url).bearer_auth("mast_ag_wrong");
        let refused = request.json(&body).send().await.unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{action}");
        let audit = h.req(Method::GET, "/audit?limit=1", None).await;
        let event = &audit.body["events"][0];
        assert_eq!(event["event_type"], "auth.denied");
        assert_eq!(
            event["sanitized_meta"]["path"],
            format!("/api/v1/services/{{id}}/{action}")
        );
    }
}
