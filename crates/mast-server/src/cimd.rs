//! Client ID Metadata Documents of inbound OAuth clients
//! (draft-ietf-oauth-client-id-metadata-document): a client names itself by the `https://`
//! URL of a public JSON document, which MAST fetches instead of having it register.
//!
//! Anyone can put any URL in an authorization request, so a caller must authenticate the
//! User and apply a rate limit before [`CimdFetcher::fetch`].

use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use http::header::{ACCEPT, ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING};
use mast_core::{InboundOAuthClient, InboundOAuthClientId, InboundOAuthClientKind, now_ms};
use mast_egress::{EgressClientPool, EgressPolicy, EgressTimeouts};
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::Url;

use crate::routes::oauth_as::{MAX_CLIENT_NAME, valid_client_name, valid_redirect_uris};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DOCUMENT: usize = 5 * 1024;
pub(crate) const MAX_CLIENT_ID: usize = 2048;
const DEFAULT_CACHE_SECS: i64 = 300;
const MIN_CACHE_SECS: i64 = 60;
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
        // Checked on the raw text: the URL parser drops tabs, turns `\` into `/`, and
        // resolves the dot segments that must be refused.
        let rest = raw
            .strip_prefix("https://")
            .ok_or("client_id URL must use https://")?;
        if raw.len() > MAX_CLIENT_ID
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || raw.contains(['\\', '#'])
        {
            return Err("client_id URL is malformed");
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(end) => rest.split_at(end),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') || url.host_str().is_none() {
            return Err("client_id URL must have a host and no user information");
        }
        let path = path
            .split('?')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if path.is_empty() || path == "/" {
            return Err("client_id URL must have a path");
        }
        if ["%2e", "%2f", "%5c"].iter().any(|code| path.contains(code))
            || path.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err("client_id URL must not have dot segments or encoded separators");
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
    /// Loosens the network guard so that a test can serve documents from loopback. MAST
    /// itself has no setting for this.
    pub fn for_tests(policy: EgressPolicy, clients: EgressClientPool) -> Self {
        Self {
            policy,
            clients: Arc::new(clients),
        }
    }

    /// Fetches and validates the document at `id`. Nothing it links to is ever fetched.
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
            cached_until: Some(now + cache_secs * 1000),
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
        client_name: Option<String>,
        redirect_uris: Vec<String>,
        token_endpoint_auth_method: Option<String>,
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
    if document
        .token_endpoint_auth_method
        .is_some_and(|method| method != "none")
        || document.client_secret.is_some()
        || document.client_secret_expires_at.is_some()
    {
        return Err("client_id metadata document must describe a public client");
    }
    if !valid_redirect_uris(&document.redirect_uris) {
        return Err("client_id metadata document has invalid redirect_uris");
    }
    let client_name = match document.client_name {
        Some(name) => name.trim().to_owned(),
        None => id.host().chars().take(MAX_CLIENT_NAME).collect(),
    };
    if !valid_client_name(&client_name) {
        return Err("client_id metadata document has an invalid client_name");
    }
    Ok((client_name, document.redirect_uris))
}

/// How long a document may be reused. Zero means that the next authorization fetches again.
fn cache_secs(headers: &HeaderMap) -> i64 {
    let mut max_age = None;
    for value in headers.get_all(CACHE_CONTROL) {
        for directive in value.to_str().unwrap_or_default().split(',') {
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            match name.trim().to_ascii_lowercase().as_str() {
                "no-store" | "no-cache" => return 0,
                "max-age" => max_age = value.trim().trim_matches('"').parse::<i64>().ok(),
                _ => {}
            }
        }
    }
    max_age.map_or(DEFAULT_CACHE_SECS, |secs| {
        secs.clamp(MIN_CACHE_SECS, MAX_CACHE_SECS)
    })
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
        ] {
            let parsed = ClientIdUrl::parse(url).unwrap().unwrap();
            assert_eq!(parsed.host(), "app.example.test");
        }
        assert!(ClientIdUrl::parse("mast_oc_abc-_123").unwrap().is_none());
        let long = format!("https://app.example.test/{}", "a".repeat(MAX_CLIENT_ID));
        for url in [
            "http://app.example.test/client.json",
            "HTTPS://app.example.test/client.json",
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
                r#"{{"client_id":"https://app.example.test/client.json","redirect_uris":["https://app.example.test/cb"]{extra}}}"#
            )
        };
        assert_eq!(check(&with("")).unwrap().0, "app.example.test");
        let named = with(
            r#","client_name":" App ","token_endpoint_auth_method":"none","logo_uri":"https://x.test/l""#,
        );
        assert_eq!(check(&named).unwrap().0, "App");
        for extra in [
            r#","token_endpoint_auth_method":"client_secret_post""#,
            r#","token_endpoint_auth_method":"private_key_jwt""#,
            r#","client_secret":"x""#,
            r#","client_name":"""#,
            r#","client_name":"a\nb""#,
            r#","client_id":"https://app.example.test/client.json""#,
        ] {
            assert!(check(&with(extra)).is_err(), "{extra}");
        }
        let long_name = format!(r#","client_name":"{}""#, "n".repeat(129));
        assert!(check(&with(&long_name)).is_err());
        let uris = |uris: &str| {
            format!(
                r#"{{"client_id":"https://app.example.test/client.json","redirect_uris":{uris}}}"#
            )
        };
        let eleven = serde_json::json!(vec!["https://app.example.test/cb"; 11]).to_string();
        for bad in ["[]", r#"["http://app.example.test/cb"]"#, "null", &eleven] {
            assert!(check(&uris(bad)).is_err(), "{bad}");
        }
        for body in [
            "",
            "null",
            r#"["https://app.example.test/client.json",null,["https://app.example.test/cb"],null,null,null]"#,
            r#"{"client_id":"https://app.example.test/client.json"}"#,
            r#"{"client_id":"https://app.example.test:443/client.json","redirect_uris":["https://app.example.test/cb"]}"#,
        ] {
            assert!(check(body).is_err(), "{body}");
        }
    }

    #[test]
    fn cache_lifetime_is_bounded() {
        for (value, expected) in [
            (None, 300),
            (Some("public"), 300),
            (Some("max-age=junk"), 300),
            (Some("max-age=0"), 60),
            (Some("public, Max-Age=600"), 600),
            (Some("max-age=999999"), 3600),
            (Some("max-age=600, no-cache"), 0),
            (Some("no-store"), 0),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert(CACHE_CONTROL, value.parse().unwrap());
            }
            assert_eq!(cache_secs(&headers), expected, "{value:?}");
        }
    }
}
