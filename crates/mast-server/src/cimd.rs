//! Client ID Metadata Documents of inbound OAuth clients
//! (draft-ietf-oauth-client-id-metadata-document): a client names itself by the `https://`
//! URL of a public JSON document, which MAST fetches instead of having it register.
//!
//! Anyone can put any URL in an authorization request, so a caller must authenticate the
//! User and apply a rate limit before [`CimdFetcher::fetch`].

use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use http::header::{ACCEPT, ACCEPT_ENCODING, AGE, CACHE_CONTROL, CONTENT_ENCODING};
use mast_core::{InboundOAuthClient, InboundOAuthClientId, InboundOAuthClientKind, now_ms};
use mast_egress::{EgressClientPool, EgressPolicy, EgressTimeouts};
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::Url;

use crate::routes::oauth_as::{valid_client_name, valid_redirect_uris};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DOCUMENT: usize = 5 * 1024;
pub(crate) const MAX_CLIENT_ID: usize = 2048;
const DEFAULT_CACHE_SECS: i64 = 300;
const MAX_CACHE_SECS: i64 = 3600;

/// One message for every failed request, so that a User cannot use MAST to tell blocked,
/// closed and unknown hosts apart.
const UNREACHABLE: &str = "client_id metadata document could not be fetched";

/// A `client_id` that is a well-formed metadata document URL.
#[derive(Clone, Debug)]
pub(crate) struct ClientIdUrl {
    /// As the client wrote it. Client IDs are compared as strings, never normalized.
    raw: String,
    url: Url,
}

impl ClientIdUrl {
    /// `Ok(None)` if `raw` is not a URL at all, as the IDs MAST hands out are not.
    pub(crate) fn parse(raw: &str) -> Result<Option<Self>, &'static str> {
        let Ok(url) = Url::parse(raw) else {
            return Ok(None);
        };
        if url.scheme() != "https" {
            return Err("client_id URL must use https://");
        }
        // The URL parser lowercases hosts, drops tabs and default ports, turns `\` into `/`
        // and resolves dot segments. Refusing whatever it would change leaves one spelling,
        // so the ID that is compared is also exactly what is fetched.
        if raw.len() > MAX_CLIENT_ID || url.as_str() != raw {
            return Err("client_id URL is not in canonical form");
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err("client_id URL must have no user information or fragment");
        }
        let path = url.path().to_ascii_lowercase();
        if path == "/" {
            return Err("client_id URL must have a path");
        }
        if ["%2e", "%2f", "%5c"].iter().any(|code| path.contains(code)) {
            return Err("client_id URL must not have encoded dots or separators");
        }
        // The URL parser lets these through unchanged.
        let escaped = |rest: &str| {
            let digits = rest.as_bytes().get(..2);
            digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        };
        if !raw.split('%').skip(1).all(escaped) {
            return Err("client_id URL has a malformed percent-escape");
        }
        Ok(Some(Self {
            raw: raw.to_owned(),
            url,
        }))
    }

    /// The host that vouches for the client, in ASCII form.
    pub(crate) fn host(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }
}

/// Fetches metadata documents. The default reaches public addresses only and trusts the
/// public web PKI; anything else is for tests.
#[derive(Clone, Debug, Default)]
pub struct CimdFetcher {
    policy: EgressPolicy,
    clients: Arc<EgressClientPool>,
}

impl CimdFetcher {
    /// Loosens the network guard so that a test can serve documents from loopback.
    #[cfg(feature = "test-support")]
    pub fn for_tests(policy: EgressPolicy, clients: EgressClientPool) -> Self {
        Self {
            policy,
            clients: Arc::new(clients),
        }
    }

    /// Fetches and validates the document at `id`. Nothing it links to is ever fetched.
    /// `cached_until` is `None` if the response may not be reused, and so not stored either.
    pub(crate) async fn fetch(&self, id: &ClientIdUrl) -> Result<InboundOAuthClient, &'static str> {
        let timeouts = EgressTimeouts {
            total: Some(FETCH_TIMEOUT),
            ..EgressTimeouts::default()
        };
        let unreachable = |error: &dyn std::fmt::Display| {
            tracing::info!(host = id.host(), %error, "client metadata document fetch failed");
            UNREACHABLE
        };
        let mut response = self
            .clients
            .client(&self.policy, timeouts)
            .and_then(|client| client.get(id.url.clone()))
            .map_err(|error| unreachable(&error))?
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|error| unreachable(&error.without_url()))?;
        if response.status() != http::StatusCode::OK {
            return Err(unreachable(&response.status()));
        }
        let identity =
            |value: &http::HeaderValue| value.as_bytes().eq_ignore_ascii_case(b"identity");
        if !response
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .all(identity)
        {
            return Err("client_id metadata document must not be compressed");
        }
        let cache_secs = cache_secs(response.headers());
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| unreachable(&error.without_url()))?
        {
            if body.len() + chunk.len() > MAX_DOCUMENT {
                return Err("client_id metadata document is larger than 5 KiB");
            }
            body.extend_from_slice(&chunk);
        }
        let (client_name, redirect_uris) = validate(id, &body)?;
        let now = now_ms();
        Ok(InboundOAuthClient {
            id: InboundOAuthClientId::new(),
            client_id: id.raw.clone(),
            client_name,
            redirect_uris_json: serde_json::json!(redirect_uris).to_string(),
            client_kind: InboundOAuthClientKind::Cimd,
            cached_until: (cache_secs > 0).then_some(now + cache_secs * 1000),
            created_at: now,
        })
    }
}

/// Returns the client's display name and redirect URIs.
fn validate(id: &ClientIdUrl, body: &[u8]) -> Result<(String, Vec<String>), &'static str> {
    // Members that repeat are refused by the derived parser.
    #[derive(Deserialize)]
    struct Document {
        client_id: String,
        client_name: String,
        redirect_uris: Vec<String>,
        token_endpoint_auth_method: Option<String>,
        // Since draft-03 a client can list several methods.
        token_endpoint_auth_methods_supported: Option<Vec<String>>,
        // Not in any draft, but a client that writes it is no less confidential.
        token_endpoint_auth_methods: Option<Vec<String>>,
        grant_types: Option<Vec<String>>,
        response_types: Option<Vec<String>>,
        client_secret: Option<IgnoredAny>,
        client_secret_expires_at: Option<IgnoredAny>,
    }

    // The derived parser would also take an array of the members' values.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err("client_id metadata document must be a JSON object");
    }
    let document: Document = serde_json::from_slice(body)
        .map_err(|_| "client_id metadata document is not valid client metadata")?;
    if document.client_id != id.raw {
        return Err("client_id metadata document names another client_id");
    }
    let confidential = |methods: Option<Vec<String>>| {
        methods.is_some_and(|methods| methods.is_empty() || methods.iter().any(|m| m != "none"))
    };
    if document
        .token_endpoint_auth_method
        .is_some_and(|method| method != "none")
        || confidential(document.token_endpoint_auth_methods_supported)
        || confidential(document.token_endpoint_auth_methods)
        || document.client_secret.is_some()
        || document.client_secret_expires_at.is_some()
    {
        return Err("client_id metadata document must describe a public client");
    }
    let lacks =
        |list: Option<Vec<String>>, value| list.is_some_and(|l| !l.iter().any(|v| v == value));
    if lacks(document.grant_types, "authorization_code") || lacks(document.response_types, "code") {
        return Err("client_id metadata document must allow the authorization code flow");
    }
    if !valid_redirect_uris(&document.redirect_uris) {
        return Err("client_id metadata document has invalid redirect_uris");
    }
    let client_name = document.client_name.trim().to_owned();
    if !valid_client_name(&client_name) {
        return Err("client_id metadata document has an invalid client_name");
    }
    Ok((client_name, document.redirect_uris))
}

/// How long a document may be reused. Zero means that the next authorization fetches again.
/// One copy serves every User, so this follows the rules for shared caches (RFC 9111). What
/// is unclear counts as stale.
fn cache_secs(headers: &HeaderMap) -> i64 {
    let mut lifetime: Option<i64> = None;
    for value in headers.get_all(CACHE_CONTROL) {
        let Ok(value) = value.to_str() else {
            return 0;
        };
        for directive in value.split(',') {
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            match name.trim().to_ascii_lowercase().as_str() {
                "no-store" | "no-cache" | "private" => return 0,
                "max-age" | "s-maxage" => {
                    let secs = delta_secs(value.trim().trim_matches('"')).unwrap_or(0);
                    lifetime = Some(lifetime.map_or(secs, |other| other.min(secs)));
                }
                _ => {}
            }
        }
    }
    // Time the document already spent in caches on the way here.
    let age = headers
        .get_all(AGE)
        .iter()
        .filter_map(|value| delta_secs(value.to_str().ok()?.trim()))
        .max()
        .unwrap_or(0);
    lifetime
        .unwrap_or(DEFAULT_CACHE_SECS)
        .saturating_sub(age)
        .clamp(0, MAX_CACHE_SECS)
}

fn delta_secs(raw: &str) -> Option<i64> {
    raw.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| raw.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_urls_are_checked_as_written() {
        for url in [
            "https://app.example.test/client.json",
            "https://app.example.test:8443/.well-known/client?v=1",
            "https://app.example.test/a..b/",
            "https://app.example.test/a%20b?c=%C3%a9",
        ] {
            let parsed = ClientIdUrl::parse(url).unwrap().unwrap();
            assert_eq!(parsed.host(), "app.example.test");
        }
        assert!(ClientIdUrl::parse("mast_oc_abc-_123").unwrap().is_none());
        let long = format!("https://app.example.test/{}", "a".repeat(MAX_CLIENT_ID));
        for url in [
            "http://app.example.test/client.json",
            "HTTPS://app.example.test/client.json",
            "https://App.example.test/client.json",
            "https://app.example.test:443/client.json",
            "https://app.example.test:08443/client.json",
            "https://app.example.test/a client.json",
            "https://bücher.example.test/client.json",
            "https://0x7f.1/client.json",
            " https://app.example.test/client.json",
            "https:/app.example.test/client.json",
            "https:///app.example.test/client.json",
            "ftp://app.example.test/client.json",
            "javascript:alert(1)",
            "https://app.example.test",
            "https://app.example.test/",
            "https://app.example.test?client.json",
            "https://app.example.test/client.json#",
            "https://app.example.test/client.json#part",
            "https://@app.example.test/client.json",
            "https://user@app.example.test/client.json",
            "https://user:pass@app.example.test/client.json",
            "https://app.example.test/./client.json",
            "https://app.example.test/a/../client.json",
            "https://app.example.test/a/..",
            "https://app.example.test/a/%2E%2e/client.json",
            "https://app.example.test/a%2Fclient.json",
            "https://app.example.test/client%2",
            "https://app.example.test/client%",
            "https://app.example.test/%ZZ/client.json",
            "https://app.example.test/%2/client.json",
            "https://app.example.test/%%41",
            "https://app.example.test/client.json?a=%4",
            "https://app.example.test/a%5cclient.json",
            "https://app.example.test\\client.json",
            "https://app.example.test/cli\tent.json",
            "https://app.example.test/clïent.json",
            &long,
        ] {
            assert!(ClientIdUrl::parse(url).is_err(), "{url}");
        }
    }

    #[test]
    fn documents_must_describe_this_public_client() {
        let id = ClientIdUrl::parse("https://app.example.test/client.json")
            .unwrap()
            .unwrap();
        let check = |body: &str| validate(&id, body.as_bytes());
        let with = |extra: &str| {
            format!(
                r#"{{"client_id":"https://app.example.test/client.json","client_name":" App ","redirect_uris":["https://app.example.test/cb"]{extra}}}"#
            )
        };
        assert_eq!(check(&with("")).unwrap().0, "App");
        let named = with(
            r#","token_endpoint_auth_methods_supported":["none"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","logo_uri":"https://x.test/l""#,
        );
        assert_eq!(check(&named).unwrap().0, "App");
        for extra in [
            r#","token_endpoint_auth_method":"client_secret_post""#,
            r#","token_endpoint_auth_method":"private_key_jwt""#,
            r#","client_secret":"x""#,
            r#","token_endpoint_auth_methods":["private_key_jwt"]"#,
            r#","token_endpoint_auth_methods_supported":["private_key_jwt"]"#,
            r#","token_endpoint_auth_methods_supported":["none","client_secret_basic"]"#,
            r#","token_endpoint_auth_methods_supported":[]"#,
            r#","token_endpoint_auth_methods_supported":"none""#,
            r#","token_endpoint_auth_method":"none","token_endpoint_auth_methods_supported":["private_key_jwt"]"#,
            r#","grant_types":["client_credentials"]"#,
            r#","grant_types":[]"#,
            r#","response_types":["token"]"#,
            r#","client_id":"https://app.example.test/client.json""#,
        ] {
            assert!(check(&with(extra)).is_err(), "{extra}");
        }
        let named = |member: &str| with("").replace(r#""client_name":" App ","#, member);
        assert!(check(&named(r#""client_name":"App","#)).is_ok());
        let long_name = format!(r#""client_name":"{}","#, "n".repeat(129));
        for member in [
            "",
            r#""client_name":null,"#,
            r#""client_name":" ","#,
            r#""client_name":"a\nb","#,
            &long_name,
        ] {
            assert!(check(&named(member)).is_err(), "{member}");
        }
        let uris = |uris: &str| {
            format!(
                r#"{{"client_id":"https://app.example.test/client.json","client_name":"App","redirect_uris":{uris}}}"#
            )
        };
        let eleven = serde_json::json!(vec!["https://app.example.test/cb"; 11]).to_string();
        for bad in ["[]", r#"["http://app.example.test/cb"]"#, "null", &eleven] {
            assert!(check(&uris(bad)).is_err(), "{bad}");
        }
        for body in [
            "",
            "null",
            r#"["https://app.example.test/client.json","App",["https://app.example.test/cb"],null,null,null,null,null,null,null]"#,
            r#"{"client_id":"https://app.example.test/client.json","client_name":"App"}"#,
            r#"{"client_id":"https://app.example.test:443/client.json","client_name":"App","redirect_uris":["https://app.example.test/cb"]}"#,
        ] {
            assert!(check(body).is_err(), "{body}");
        }
    }

    #[test]
    fn cache_lifetime_is_bounded() {
        for (lines, expected) in [
            (&[][..], 300),
            (&["cache-control: public"], 300),
            (&["cache-control: max-age=5"], 5),
            (&["cache-control: public, Max-Age=600"], 600),
            (&["cache-control: max-age=\"600\""], 600),
            (&["cache-control: max-age=999999"], 3600),
            (&["cache-control: max-age=0"], 0),
            (&["cache-control: max-age=junk"], 0),
            (&["cache-control: max-age"], 0),
            (&["cache-control: max-age=-1"], 0),
            (&["cache-control: max-age=+600"], 0),
            (&["cache-control: max-age=600, no-cache"], 0),
            (
                &["cache-control: max-age=600", "cache-control: No-Store"],
                0,
            ),
            (&["cache-control: private, max-age=600"], 0),
            (&["cache-control: private=\"x-user\", max-age=600"], 0),
            // Conflicts take the shortest.
            (&["cache-control: max-age=600, max-age=90"], 90),
            (
                &["cache-control: max-age=90", "cache-control: max-age=600"],
                90,
            ),
            (&["cache-control: max-age=600, max-age=junk"], 0),
            (&["cache-control: max-age=600, s-maxage=30"], 30),
            (&["cache-control: max-age=600", "age: 550"], 50),
            (&["cache-control: max-age=600", "age: 600"], 0),
            (&["cache-control: max-age=600", "age: 9000"], 0),
            (&["cache-control: max-age=600", "age: junk"], 600),
            (&["cache-control: max-age=9000", "age: 1000"], 3600),
            (&["age: 200"], 100),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                let (name, value) = line.split_once(": ").unwrap();
                let name: http::HeaderName = name.parse().unwrap();
                headers.append(name, value.parse().unwrap());
            }
            assert_eq!(cache_secs(&headers), expected, "{lines:?}");
        }
    }
}
