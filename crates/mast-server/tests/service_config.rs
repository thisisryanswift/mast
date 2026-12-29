//! `proxy_config` as clients see it: what a Service accepts, and which edits cost it its
//! Credential.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::{Harness, Reply};

async fn create(h: &mut Harness, vault_id: &str, slug: &str, proxy_config: Value) -> Reply {
    h.req(
        Method::POST,
        &format!("/vaults/{vault_id}/services"),
        Some(json!({
            "slug": slug,
            "display_name": "API",
            "service_kind": "http_upstream",
            "upstream_url": "https://api.example.test",
            "auth_mode": "static_header",
            "static_secret": { "header_name": "X-Api-Key", "value": "bound-secret" },
            "proxy_config": proxy_config,
        })),
    )
    .await
}

async fn patch(h: &mut Harness, service: &Value, proxy_config: Value) -> Reply {
    h.req(
        Method::PATCH,
        &format!("/services/{}", service["id"].as_str().unwrap()),
        Some(json!({ "proxy_config": proxy_config })),
    )
    .await
}

#[tokio::test]
async fn creating_and_patching_refuse_the_same_proxy_config() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let saved = create(&mut h, &vault_id, "saved", json!({})).await.body["service"].clone();

    let hosts = "proxy_config.allowed_hosts entries must be valid hostnames, IPs, or *.domain.tld wildcards";
    let cidrs = "proxy_config.allowed_cidrs must be valid CIDR blocks";
    let affix = "inject prefix/suffix is invalid";
    let path = "proxy_config.path_prefix must be a valid URL path starting with '/', be at most 256 characters, and not contain '..'";
    let long = "x".repeat(257);
    let many: Vec<_> = (0..65).map(|n| format!("h{n}.example.test")).collect();
    for (index, (proxy_config, message)) in [
        (json!({ "allowed_hosts": ["*"] }), hosts),
        (json!({ "allowed_hosts": many }), hosts),
        (json!({ "allowed_cidrs": ["192.0.2.0/99"] }), cidrs),
        (json!({ "allow_cidrs": ["nonsense"] }), cidrs),
        (
            json!({ "inject_header": "not a header" }),
            "inject header name is invalid",
        ),
        (json!({ "header_prefix": "a\nb" }), affix),
        (json!({ "inject_prefix": long }), affix),
        (json!({ "inject_suffix": "a\u{7f}" }), affix),
        (
            json!({ "placeholder": long }),
            "proxy_config.placeholder must be 1-256 characters",
        ),
        (json!({ "path_prefix": "/v1/../admin" }), path),
        (json!({ "path_prefix": "v1" }), path),
    ]
    .into_iter()
    .enumerate()
    {
        let created = create(
            &mut h,
            &vault_id,
            &format!("s{index}"),
            proxy_config.clone(),
        )
        .await;
        let patched = patch(&mut h, &saved, proxy_config.clone()).await;
        for refused in [created, patched] {
            assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(refused.body["error"]["code"], "validation_error");
            assert_eq!(refused.body["error"]["message"], message, "{proxy_config}");
        }
    }
    let listed = h
        .req(Method::GET, &format!("/vaults/{vault_id}/services"), None)
        .await;
    assert_eq!(listed.body["services"], json!([saved]));
}

#[tokio::test]
async fn a_blank_header_means_the_secrets_own_on_create_and_none_on_patch() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let blank = json!({ "inject_header": "  " });
    let created = create(&mut h, &vault_id, "api", blank.clone()).await;
    let service = &created.body["service"];
    assert_eq!(service["static_header_name"], "x-api-key");
    let untouched = patch(&mut h, service, json!({ "path_prefix": "/v1" })).await;
    assert_eq!(untouched.body["service"]["static_header_name"], "x-api-key");
    let cleared = patch(&mut h, service, blank).await;
    assert_eq!(cleared.body["service"]["static_header_name"], Value::Null);
    assert_eq!(cleared.body["service"]["path_prefix"], "/v1");
}

/// Without `allowed_hosts`, a Service reaches the host of its upstream URL and no other.
#[tokio::test]
async fn only_a_host_the_service_could_not_reach_before_costs_it_its_credential() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let created = create(&mut h, &vault_id, "api", json!({})).await;
    let service = &created.body["service"];
    assert_eq!(service["has_credential"], true);

    for (allowed_hosts, keeps) in [
        // Spelling out the host that was implied adds nothing.
        (json!(["API.example.test"]), true),
        (json!([]), true),
        (json!(["other.example.test"]), false),
    ] {
        let body = json!({ "allowed_hosts": allowed_hosts });
        let patched = patch(&mut h, service, body).await;
        assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
        let has_credential = &patched.body["service"]["has_credential"];
        assert_eq!(has_credential, &json!(keeps), "{allowed_hosts}");
    }

    // Falling back to the upstream host adds one here.
    let body = json!({ "allowed_hosts": ["other.example.test"] });
    let created = create(&mut h, &vault_id, "narrow", body).await;
    let service = &created.body["service"];
    assert_eq!(service["has_credential"], true);
    let patched = patch(&mut h, service, json!({ "allowed_hosts": [] })).await;
    assert_eq!(patched.body["service"]["has_credential"], false);
}
