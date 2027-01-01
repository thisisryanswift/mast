//! `UpstreamOAuthClient` against mock authorization servers. There is no Store and no Vault.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use common::{Server, serve};
use http::header::AUTHORIZATION;
use http::{HeaderMap, StatusCode};
use mast_core::*;
use mast_egress::{EgressClientPool, EgressPolicy};
use mast_mcp::*;
use serde_json::{Value, json};
use url::Url;

const NOW: i64 = 1_000_000;

fn client() -> UpstreamOAuthClient {
    UpstreamOAuthClient::new(Arc::default())
}

fn loopback() -> EgressPolicy {
    EgressPolicy::new(Vec::new(), true)
}

/// The `Authorization` header and body of each request.
type Seen = Arc<Mutex<Vec<(Option<String>, String)>>>;

/// Gives `answer` to every request.
async fn answering(status: StatusCode, answer: Value) -> (String, Seen, Server) {
    let seen = Seen::default();
    let log = seen.clone();
    let app = Router::new().fallback(move |headers: HeaderMap, body: String| {
        let authorization = headers.get(AUTHORIZATION);
        let authorization = authorization.map(|value| value.to_str().unwrap().to_owned());
        log.lock().unwrap().push((authorization, body));
        let answer = answer.clone();
        async move { (status, Json(answer)).into_response() }
    });
    let (base, server) = serve(app).await;
    (base, seen, server)
}

fn configured(base: &str, secret: Option<&str>, basic_auth: bool) -> RegisteredClient {
    RegisteredClient::configured(OAuth21ClientSecretPayload {
        client_id: "client id".into(),
        client_secret: secret.map(str::to_owned),
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        issuer: None,
        scopes: vec![],
        basic_auth,
    })
}

fn code_request(resource: &Url) -> TokenRequest<'_> {
    TokenRequest {
        grant: TokenGrant::AuthorizationCode {
            code: "secret-code",
            redirect_uri: "https://mast.example/cb",
            verifier: "secret-verifier",
        },
        resource,
        include_resource: true,
    }
}

fn refresh_request(resource: &Url) -> TokenRequest<'_> {
    TokenRequest {
        grant: TokenGrant::RefreshToken("secret-refresh"),
        resource,
        include_resource: false,
    }
}

#[tokio::test]
async fn an_exchange_sends_the_grant_and_authenticates_as_the_client_was_configured() {
    let tokens = json!({
        "access_token": "a", "refresh_token": "", "token_type": "bearer", "expires_in": 60,
    });
    let (base, seen, _server) = answering(StatusCode::OK, tokens).await;
    let resource = Url::parse(&format!("{base}/mcp")).unwrap();
    let port = resource.port().unwrap();
    let code = format!(
        "grant_type=authorization_code&code=secret-code\
         &redirect_uri=https%3A%2F%2Fmast.example%2Fcb&code_verifier=secret-verifier\
         &resource=http%3A%2F%2F127.0.0.1%3A{port}%2Fmcp"
    );
    let refresh = "grant_type=refresh_token&refresh_token=secret-refresh";
    // `client+id:s%2Fcret` in base64: RFC 6749 section 2.3.1 encodes both halves first.
    let basic = Some("Basic Y2xpZW50K2lkOnMlMkZjcmV0".to_owned());
    for (secret, basic_auth, header, suffix) in [
        (None, false, None, "&client_id=client+id"),
        (
            Some("s/cret"),
            false,
            None,
            "&client_id=client+id&client_secret=s%2Fcret",
        ),
        (Some("s/cret"), true, basic, ""),
    ] {
        let registered = configured(&base, secret, basic_auth);
        for (request, expected) in [
            (code_request(&resource), code.as_str()),
            (refresh_request(&resource), refresh),
        ] {
            let tokens = client()
                .exchange(&registered, request, &loopback(), NOW)
                .await
                .unwrap();
            assert_eq!(tokens.access_token, "a");
            assert!(tokens.refresh_token.is_none(), "an empty one is none");
            assert_eq!(tokens.expires_at_ms, Some(1_060_000));
            let sent = seen.lock().unwrap().pop().unwrap();
            assert_eq!(sent, (header.clone(), format!("{expected}{suffix}")));
        }
    }
}

#[tokio::test]
async fn a_failed_exchange_tells_a_refusal_from_an_outage_and_quotes_nothing() {
    let ok = json!({"access_token": "leaked-token", "token_type": "Bearer"});
    let with = |name: &str, value: Value| {
        let mut tokens = ok.clone();
        tokens[name] = value;
        tokens
    };
    let echo = json!({"error": "invalid_grant", "error_description": "leaked-token"});
    for (status, answer, refused) in [
        (StatusCode::BAD_REQUEST, echo.clone(), true),
        (StatusCode::UNAUTHORIZED, echo.clone(), true),
        (StatusCode::FORBIDDEN, echo.clone(), true),
        (StatusCode::OK, echo.clone(), true),
        (StatusCode::OK, with("token_type", json!("mac")), true),
        (
            StatusCode::OK,
            with("access_token", json!("leaked-token\r\nx: 1")),
            true,
        ),
        (StatusCode::INTERNAL_SERVER_ERROR, echo, false),
        (StatusCode::FOUND, ok.clone(), false),
        (StatusCode::OK, json!("leaked-token"), false),
        (StatusCode::OK, with("access_token", json!("")), false),
        (StatusCode::OK, with("expires_in", json!(0)), false),
    ] {
        let (base, _, _server) = answering(status, answer.clone()).await;
        let resource = Url::parse(&base).unwrap();
        let registered = configured(&base, Some("secret-client"), false);
        let result = client()
            .exchange(&registered, code_request(&resource), &loopback(), NOW)
            .await;
        let error = result.err().expect("no usable tokens");
        let expected = match refused {
            true => matches!(error, MastError::UpstreamAuth(_)),
            false => matches!(error, MastError::Upstream(_)),
        };
        assert!(expected, "{status} {answer}: {error:?}");
        let message = format!("{error} {error:?}");
        assert!(!message.contains("leaked"), "{message}");
        assert!(!message.contains("secret-"), "{message}");
    }
}

#[tokio::test]
async fn an_exchange_sends_nothing_to_an_endpoint_that_is_not_allowed() {
    let (base, seen, _server) = answering(StatusCode::OK, json!({})).await;
    let registered = configured(&base, Some("secret-client"), false);
    let local = Url::parse(&base).unwrap();
    let blocked = client()
        .exchange(
            &registered,
            code_request(&local),
            &EgressPolicy::default(),
            NOW,
        )
        .await;
    assert!(matches!(blocked.err(), Some(MastError::EgressForbidden(_))));
    // Plain HTTP is only for a Service that itself is on loopback.
    let public = Url::parse("https://mcp.example.test/").unwrap();
    let insecure = client()
        .exchange(&registered, code_request(&public), &loopback(), NOW)
        .await;
    assert!(matches!(insecure.err(), Some(MastError::Upstream(_))));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn registration_accepts_only_the_authentication_it_asked_for() {
    let answer = |secret: Option<&str>, method: Option<&str>| {
        json!({
            "client_id": "c", "client_secret": secret, "token_endpoint_auth_method": method,
        })
    };
    let (post, basic) = ("client_secret_post", "client_secret_basic");
    // What the server supports, what it answers, and what MAST asks for if that is accepted.
    for (supported, answer, expected) in [
        (json!([basic, post, "none"]), answer(None, None), Ok("none")),
        (
            json!([basic, post]),
            answer(Some("s"), Some(post)),
            Ok(post),
        ),
        (json!([basic]), answer(Some("s"), None), Ok(basic)),
        (Value::Null, answer(Some("s"), None), Ok(basic)),
        (json!(["private_key_jwt"]), answer(None, None), Err(0)),
        (json!(["none"]), answer(None, Some(post)), Err(1)),
        (json!([post]), answer(None, None), Err(1)),
        (json!([post]), answer(Some(""), None), Err(1)),
    ] {
        let (base, seen, _server) = answering(StatusCode::CREATED, answer).await;
        let metadata: DiscoveredOAuthMetadata = serde_json::from_value(json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
            "token_endpoint_auth_methods_supported": supported,
        }))
        .unwrap();
        let redirect = "https://mast.example/oauth/callback";
        let scopes = ["read".to_owned(), "write".to_owned()];
        // Offered, but this server cannot use it.
        let document = ClientMetadataDocument::new("https://mast.example");
        let result = client()
            .identify(&metadata, document, redirect, &scopes, &loopback())
            .await;
        let sent = seen.lock().unwrap();
        match expected {
            Ok(method) => {
                let registered = result.expect("registered");
                assert_eq!(registered.registration_kind, RegistrationKind::Dcr);
                assert_eq!(registered.client.client_id, "c");
                assert_eq!(registered.client.client_secret.is_some(), method != "none");
                assert_eq!(registered.client.basic_auth, method == basic);
                let body: Value = serde_json::from_str(&sent[0].1).unwrap();
                assert_eq!(body["token_endpoint_auth_method"], method);
                assert_eq!(body["redirect_uris"], json!([redirect]));
                assert_eq!(body["scope"], "read write");
            }
            Err(requests) => {
                assert!(matches!(result.err(), Some(MastError::Upstream(_))));
                assert_eq!(sent.len(), requests, "{supported}");
            }
        }
    }
}

/// An Admin narrows the policy of a Service while its discovery is under way.
#[tokio::test]
async fn every_discovery_request_uses_the_policy_of_that_moment() {
    struct Narrowing(AtomicUsize);
    #[async_trait::async_trait]
    impl EgressPolicySource for Narrowing {
        async fn current(&self) -> MastResult<EgressPolicy> {
            Ok(match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => loopback(),
                _ => EgressPolicy::default(),
            })
        }
    }
    let (base, seen, _server) = answering(StatusCode::NOT_FOUND, json!({})).await;
    let policy = Narrowing(AtomicUsize::new(0));
    let result = client().discover(&format!("{base}/mcp"), &policy).await;
    assert!(
        matches!(result, Err(MastError::EgressForbidden(_))),
        "{result:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// Allowing the MCP server's address must not open the address its metadata names.
#[tokio::test]
async fn a_private_authorization_server_is_not_implied_by_a_private_service() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resource = format!("http://{}/mcp", listener.local_addr().unwrap());
    let metadata = json!({"resource": resource, "authorization_servers": ["http://127.0.0.2:9"]});
    let app = Router::new().route(
        "/.well-known/oauth-protected-resource/mcp",
        get(move || async move { axum::Json(metadata) }),
    );
    let _server = Server(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    let policy = EgressPolicy::parse(&["127.0.0.1/32"], false).unwrap();
    assert!(matches!(
        client().discover(&resource, &policy).await,
        Err(MastError::EgressForbidden(_))
    ));
}

#[tokio::test]
async fn discovery_stops_at_the_first_egress_refusal() {
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};

    /// Answers with a blocked address once, then with an allowed one.
    struct Rebinding(AtomicUsize);
    impl Resolve for Rebinding {
        fn resolve(&self, _: Name) -> Resolving {
            let ip = match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => [10, 0, 0, 1],
                _ => [127, 0, 0, 1],
            };
            let address = std::net::SocketAddr::from((ip, 0));
            Box::pin(async move { Ok(Box::new(std::iter::once(address)) as Addrs) })
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let resolver = Arc::new(Rebinding(AtomicUsize::new(0)));
    let oauth =
        UpstreamOAuthClient::new(Arc::new(EgressClientPool::with_resolver(resolver.clone())));
    let result = oauth
        .discover(
            &format!("https://mcp.example.test:{port}/mcp"),
            &EgressPolicy::new(Vec::new(), true),
        )
        .await;
    assert!(
        matches!(result, Err(MastError::EgressForbidden(_))),
        "{result:?}"
    );
    assert_eq!(resolver.0.load(Ordering::SeqCst), 1, "no second attempt");
    let connection = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(connection.is_err());
}

#[test]
fn the_client_metadata_document_needs_a_public_https_base() {
    for base in ["https://mast.example", "https://mast.example/"] {
        assert_eq!(
            serde_json::to_value(ClientMetadataDocument::new(base).unwrap()).unwrap(),
            json!({
                "client_id": "https://mast.example/oauth/client-metadata.json",
                "client_name": "MAST",
                "client_uri": "https://mast.example",
                "redirect_uris": ["https://mast.example/oauth/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })
        );
    }
    for base in [
        "",
        "http://mast.example",
        "http://127.0.0.1:8443",
        "https://localhost:8443",
        "https://mast.localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://user@mast.example",
        "https://mast.example?x=1",
        "https://mast.example#x",
    ] {
        assert!(ClientMetadataDocument::new(base).is_none(), "{base}");
    }
}

#[tokio::test]
async fn discovery_tries_the_well_known_locations_in_order() {
    const LOCATIONS: [&str; 3] = [
        "/.well-known/oauth-authorization-server/tenant",
        "/.well-known/openid-configuration/tenant",
        "/tenant/.well-known/openid-configuration",
    ];
    for serving in 0..LOCATIONS.len() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let resource = format!("{base}/mcp");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = Router::new().fallback(move |uri: http::Uri| {
            let (base, log) = (base.clone(), log.clone());
            async move {
                let path = uri.path().to_owned();
                if path == "/.well-known/oauth-protected-resource/mcp" {
                    return Json(json!({
                        "resource": format!("{base}/mcp"),
                        "authorization_servers": [format!("{base}/tenant")],
                    }))
                    .into_response();
                }
                let found = path == LOCATIONS[serving];
                log.lock().unwrap().push(path);
                if found {
                    return Json(json!({
                        "issuer": format!("{base}/tenant"),
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "code_challenge_methods_supported": ["S256"],
                    }))
                    .into_response();
                }
                // A web app that answers every unknown path with its page.
                "<!doctype html>".into_response()
            }
        });
        let _server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let metadata = client()
            .discover(&resource, &EgressPolicy::new(Vec::new(), true))
            .await
            .unwrap();
        assert!(!metadata.client_id_metadata_document_supported);
        assert_eq!(*seen.lock().unwrap(), LOCATIONS[..=serving]);
    }
}

#[tokio::test]
async fn discovery_accepts_only_json_objects_with_status_200() {
    // The document under test is served first; the others are always valid.
    for (resource_path, status, as_array, accepted) in [
        (true, StatusCode::OK, false, true),
        (true, StatusCode::OK, true, false),
        (true, StatusCode::CREATED, false, false),
        (
            true,
            StatusCode::NON_AUTHORITATIVE_INFORMATION,
            false,
            false,
        ),
        (false, StatusCode::OK, false, true),
        (false, StatusCode::OK, true, false),
        (false, StatusCode::CREATED, false, false),
        (false, StatusCode::NO_CONTENT, false, false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let resource = format!("{base}/mcp");
        let app = Router::new().fallback(move |uri: http::Uri| async move {
            let is_resource = uri.path() == "/.well-known/oauth-protected-resource/mcp";
            let (object, array) = if is_resource {
                let (resource, servers) = (format!("{base}/mcp"), json!([base]));
                (
                    json!({"resource": resource, "authorization_servers": servers}),
                    json!([resource, servers]),
                )
            } else if uri.path().starts_with("/.well-known/oauth-authorization") {
                let (authorize, token) = (format!("{base}/authorize"), format!("{base}/token"));
                (
                    json!({
                        "issuer": base,
                        "authorization_endpoint": authorize,
                        "token_endpoint": token,
                        "code_challenge_methods_supported": ["S256"],
                    }),
                    // The same values in the order of the struct's fields.
                    json!([
                        base,
                        authorize,
                        token,
                        null,
                        [],
                        ["S256"],
                        null,
                        false,
                        false
                    ]),
                )
            } else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if is_resource != resource_path {
                return Json(object).into_response();
            }
            let body = if as_array { array } else { object };
            (status, Json(body)).into_response()
        });
        let _server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let result = client()
            .discover(&resource, &EgressPolicy::new(Vec::new(), true))
            .await;
        assert_eq!(
            result.is_ok(),
            accepted,
            "{resource_path} {status} {as_array}: {result:?}"
        );
    }
}
