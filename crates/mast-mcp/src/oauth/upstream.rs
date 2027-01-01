//! Client of an upstream OAuth 2.1 authorization server.
//!
//! Covers what MAST and an authorization server say to each other: discovery, how MAST
//! identifies itself, and the token endpoint. Every request goes through the egress guard
//! under a policy the caller names. Nothing here knows of the Store, Vaults or locks.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use http::header::WWW_AUTHENTICATE;
use mast_core::*;
use mast_egress::{EgressClient, EgressClientPool, EgressPolicy, EgressTimeouts, GuardedRequest};
use reqwest::Response;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::ZeroizeOnDrop;

use super::client_metadata::ClientMetadataDocument;
use crate::endpoint::{
    discovery_resource, endpoint_url, require_secure_discovery, send_error, upstream, upstream_auth,
};
use crate::scopes::advertised_scopes;

const OAUTH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct OAuth21ClientSecretPayload {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub issuer: Option<String>,
    pub scopes: Vec<String>,
    /// When true, authenticate to the token endpoint with HTTP Basic
    /// (`client_secret_basic`) instead of POST form parameters (`client_secret_post`).
    #[serde(default)]
    pub basic_auth: bool,
}

impl OAuth21ClientSecretPayload {
    /// Whether nothing that matters to an enrollment differs.
    pub(super) fn is_same(&self, other: &Self) -> bool {
        self.client_id == other.client_id
            && self.client_secret == other.client_secret
            && self.authorization_endpoint == other.authorization_endpoint
            && self.token_endpoint == other.token_endpoint
            && self.issuer == other.issuer
            && self.scopes == other.scopes
            && self.basic_auth == other.basic_auth
    }
}

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct OAuth21TokenPayload {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub scope: Option<String>,
    pub expires_at_ms: Option<i64>,
}

/// How the authorization server knows the client MAST presents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationKind {
    /// Configured on the Service by a User.
    Static,
    /// By the URL of [`ClientMetadataDocument`].
    Cimd,
    /// Registered for this enrollment (RFC 7591). Records written before the kind was
    /// stored hold only such clients.
    #[default]
    Dcr,
}

/// The client MAST presents to one authorization server.
#[derive(Deserialize, Serialize)]
pub struct RegisteredClient {
    pub client: OAuth21ClientSecretPayload,
    basic_auth: bool,
    #[serde(default)]
    pub registration_kind: RegistrationKind,
}

impl RegisteredClient {
    /// The client a User configured on the Service.
    pub fn configured(client: OAuth21ClientSecretPayload) -> Self {
        Self {
            basic_auth: client.basic_auth,
            client,
            registration_kind: RegistrationKind::Static,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DiscoveredOAuthMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    /// Those of the protected resource if it lists any, else the authorization server's.
    #[serde(default, deserialize_with = "advertised_scopes")]
    pub scopes_supported: Vec<String>,
    pub code_challenge_methods_supported: Option<Vec<String>>,
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    #[serde(default)]
    pub client_id_metadata_document_supported: bool,
}

/// Where a discovery gets the egress policy for each of its requests. The policy of a saved
/// Service can change while one is under way.
#[async_trait]
pub trait EgressPolicySource: Send + Sync {
    async fn current(&self) -> MastResult<EgressPolicy>;
}

#[async_trait]
impl EgressPolicySource for EgressPolicy {
    async fn current(&self) -> MastResult<EgressPolicy> {
        Ok(self.clone())
    }
}

/// What to trade for tokens. Holds secrets, so it cannot be printed.
pub enum TokenGrant<'a> {
    AuthorizationCode {
        code: &'a str,
        redirect_uri: &'a str,
        verifier: &'a str,
    },
    RefreshToken(&'a str),
}

pub struct TokenRequest<'a> {
    pub grant: TokenGrant<'a>,
    /// What the tokens are for.
    pub resource: &'a Url,
    /// Whether to name `resource` to the authorization server (RFC 8707).
    pub include_resource: bool,
}

pub struct UpstreamOAuthClient {
    egress: Arc<EgressClientPool>,
}

impl UpstreamOAuthClient {
    pub fn new(egress: Arc<EgressClientPool>) -> Self {
        Self { egress }
    }

    fn client(&self, policy: &EgressPolicy) -> MastResult<EgressClient> {
        self.egress.client(policy, EgressTimeouts::default())
    }

    async fn discovery_get(
        &self,
        policy: &dyn EgressPolicySource,
        url: Url,
    ) -> MastResult<GuardedRequest> {
        let client = self.client(&policy.current().await?)?;
        Ok(client.get(url)?.timeout(OAUTH_TIMEOUT))
    }

    /// Finds the authorization server of a protected resource (RFC 9728) and its metadata
    /// (RFC 8414 or OpenID Connect Discovery). Requires PKCE `S256`.
    pub async fn discover(
        &self,
        upstream_url: &str,
        policy: &dyn EgressPolicySource,
    ) -> MastResult<DiscoveredOAuthMetadata> {
        #[derive(Deserialize)]
        struct ResourceMetadata {
            resource: String,
            authorization_servers: Vec<String>,
            #[serde(default, deserialize_with = "advertised_scopes")]
            scopes_supported: Vec<String>,
        }

        let resource = discovery_resource(upstream_url)?;
        let well_known = metadata_url(&resource, "oauth-protected-resource", true);
        let response = checked_send(self.discovery_get(policy, well_known).await?).await;
        let metadata: ResourceMetadata = match response {
            Ok(response) if response.status() == StatusCode::OK => read_metadata(response).await?,
            // Refused by policy, not missing: do not try the same host another way.
            Err(error @ (MastError::Forbidden(_) | MastError::EgressForbidden(_))) => {
                return Err(error);
            }
            _ => {
                let response =
                    checked_send(self.discovery_get(policy, resource.clone()).await?).await?;
                let advertised = (response.status() == StatusCode::UNAUTHORIZED)
                    .then(|| {
                        response
                            .headers()
                            .get_all(WWW_AUTHENTICATE)
                            .iter()
                            .filter_map(|value| value.to_str().ok())
                            .find_map(resource_metadata_challenge)
                    })
                    .flatten();
                let metadata_url = if let Some(advertised) = advertised {
                    endpoint_url(advertised)?
                } else if resource.path() != "/" {
                    resource
                        .join("/.well-known/oauth-protected-resource")
                        .map_err(|_| upstream("Invalid protected resource metadata URL"))?
                } else {
                    return Err(upstream("Protected resource metadata was not advertised"));
                };
                require_secure_discovery(&resource, &metadata_url)?;
                let request = self.discovery_get(policy, metadata_url).await?;
                read_metadata(checked_send(request).await?).await?
            }
        };
        if endpoint_url(&metadata.resource)? != resource {
            return Err(upstream("Protected resource identifier mismatch"));
        }
        let issuer = metadata
            .authorization_servers
            .first()
            .ok_or_else(|| upstream("No authorization server advertised"))?;
        let mut discovered = self.discover_issuer(issuer, &resource, policy).await?;
        if !metadata.scopes_supported.is_empty() {
            discovered.scopes_supported = metadata.scopes_supported;
        }
        Ok(discovered)
    }

    async fn discover_issuer(
        &self,
        issuer: &str,
        resource: &Url,
        policy: &dyn EgressPolicySource,
    ) -> MastResult<DiscoveredOAuthMetadata> {
        let issuer_url = endpoint_url(issuer)?;
        require_secure_discovery(resource, &issuer_url)?;
        if issuer_url.query().is_some() {
            return Err(upstream("Invalid authorization server issuer"));
        }
        let mut candidates = vec![
            metadata_url(&issuer_url, "oauth-authorization-server", true),
            metadata_url(&issuer_url, "openid-configuration", true),
            metadata_url(&issuer_url, "openid-configuration", false),
        ];
        // Both OpenID locations are the same for an issuer without a path.
        candidates.dedup();
        let mut found = Err(upstream("Authorization server metadata was not found"));
        for candidate in candidates {
            // A failed request ends discovery, above all one refused by the egress policy.
            // Only an answer that is not metadata moves on to the next location.
            let response = checked_send(self.discovery_get(policy, candidate).await?).await?;
            found = read_metadata::<DiscoveredOAuthMetadata>(response).await;
            if found.is_ok() {
                break;
            }
        }
        let metadata = found?;
        if metadata.issuer != issuer {
            return Err(upstream("Authorization server issuer mismatch"));
        }
        for endpoint in [&metadata.authorization_endpoint, &metadata.token_endpoint]
            .into_iter()
            .chain(metadata.registration_endpoint.iter())
        {
            require_secure_discovery(&issuer_url, &endpoint_url(endpoint)?)?;
        }
        // Leaving the list out means that PKCE is not supported (MCP 2025-11-25).
        if !metadata
            .code_challenge_methods_supported
            .iter()
            .flatten()
            .any(|method| method == "S256")
        {
            return Err(upstream("Authorization server does not support PKCE S256"));
        }
        Ok(metadata)
    }

    /// Settles how MAST identifies itself to a discovered authorization server: by
    /// `document` if the server can use it for `redirect_uri`, else by registering a new
    /// client (RFC 7591).
    pub async fn identify(
        &self,
        metadata: &DiscoveredOAuthMetadata,
        document: Option<ClientMetadataDocument>,
        redirect_uri: &str,
        scopes: &[String],
        policy: &EgressPolicy,
    ) -> MastResult<RegisteredClient> {
        // The document lists one redirect URI, so no other can be used with it.
        match document.filter(|document| document.redirect_uris[0] == redirect_uri) {
            Some(document) if accepts_metadata_document(metadata) => {
                Ok(document_client(document, metadata, scopes))
            }
            _ => self.register(metadata, redirect_uri, scopes, policy).await,
        }
    }

    async fn register(
        &self,
        metadata: &DiscoveredOAuthMetadata,
        redirect_uri: &str,
        scopes: &[String],
        policy: &EgressPolicy,
    ) -> MastResult<RegisteredClient> {
        #[derive(Deserialize, ZeroizeOnDrop)]
        struct Registration {
            client_id: String,
            client_secret: Option<String>,
            token_endpoint_auth_method: Option<String>,
        }

        let endpoint = metadata
            .registration_endpoint
            .as_deref()
            .ok_or_else(|| upstream("Dynamic client registration is unavailable"))?;
        let endpoint = endpoint_url(endpoint)?;
        require_secure_discovery(&endpoint_url(&metadata.issuer)?, &endpoint)?;
        let methods = metadata.token_endpoint_auth_methods_supported.as_deref();
        let method = if methods.is_some_and(|methods| methods.iter().any(|name| name == "none")) {
            "none"
        } else if methods
            .is_some_and(|methods| methods.iter().any(|name| name == "client_secret_post"))
        {
            "client_secret_post"
        } else if methods
            .is_none_or(|methods| methods.iter().any(|name| name == "client_secret_basic"))
        {
            "client_secret_basic"
        } else {
            return Err(upstream(
                "No supported dynamic client authentication method",
            ));
        };
        let mut body = serde_json::json!({
            "client_name": "MAST",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
        });
        if !scopes.is_empty() {
            body["scope"] = scopes.join(" ").into();
        }
        let mut result: Registration = read_json(
            checked_send(
                self.client(policy)?
                    .post(endpoint)?
                    .timeout(OAUTH_TIMEOUT)
                    .json(&body),
            )
            .await?,
        )
        .await?;
        if result.client_id.is_empty()
            || result
                .token_endpoint_auth_method
                .as_deref()
                .is_some_and(|returned| returned != method)
            || (method != "none" && result.client_secret.as_ref().is_none_or(String::is_empty))
        {
            return Err(upstream("Invalid dynamic client registration"));
        }
        Ok(RegisteredClient {
            basic_auth: method == "client_secret_basic",
            client: OAuth21ClientSecretPayload {
                client_id: std::mem::take(&mut result.client_id),
                client_secret: if method == "none" {
                    None
                } else {
                    result.client_secret.take()
                },
                authorization_endpoint: metadata.authorization_endpoint.clone(),
                token_endpoint: metadata.token_endpoint.clone(),
                issuer: Some(metadata.issuer.clone()),
                scopes: scopes.to_vec(),
                basic_auth: method == "client_secret_basic",
            },
            registration_kind: RegistrationKind::Dcr,
        })
    }

    /// Asks the token endpoint for bearer tokens that are valid at `now_ms`. A refused grant or
    /// client is `UpstreamAuth`; any other failure says nothing about them.
    pub async fn exchange(
        &self,
        registration: &RegisteredClient,
        request: TokenRequest<'_>,
        policy: &EgressPolicy,
        now_ms: i64,
    ) -> MastResult<OAuth21TokenPayload> {
        #[derive(Deserialize, ZeroizeOnDrop)]
        struct TokenResponse {
            #[serde(default)]
            access_token: String,
            refresh_token: Option<String>,
            #[serde(default)]
            token_type: String,
            scope: Option<String>,
            expires_in: Option<i64>,
            #[zeroize(skip)]
            error: Option<IgnoredAny>,
        }
        let client = &registration.client;
        let endpoint = endpoint_url(&client.token_endpoint)?;
        require_secure_discovery(request.resource, &endpoint)?;
        let mut form = match request.grant {
            TokenGrant::AuthorizationCode {
                code,
                redirect_uri,
                verifier,
            } => vec![
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
            ],
            TokenGrant::RefreshToken(token) => {
                vec![("grant_type", "refresh_token"), ("refresh_token", token)]
            }
        };
        if request.include_resource {
            form.push(("resource", request.resource.as_str()));
        }
        let mut request = self.client(policy)?.post(endpoint)?.timeout(OAUTH_TIMEOUT);
        if registration.basic_auth {
            let id = form_encode(&client.client_id);
            let secret =
                form_encode(client.client_secret.as_deref().ok_or_else(|| {
                    MastError::UpstreamAuth("Missing OAuth client secret".into())
                })?);
            request = request.basic_auth(id.expose_secret(), Some(secret.expose_secret()));
        } else {
            form.push(("client_id", &client.client_id));
            if let Some(secret) = client.client_secret.as_deref() {
                form.push(("client_secret", secret));
            }
        }
        let refused = || upstream_auth("Authorization server refused the OAuth grant or client");
        let response = checked_send(request.form(&form)).await?;
        // RFC 6749 section 5.2 uses 400 and 401. Other failures are not about the grant.
        if matches!(
            response.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(refused());
        }
        let mut response: TokenResponse = read_json(response).await?;
        // Some servers report the same errors with a 200.
        if response.error.is_some() {
            return Err(refused());
        }
        if response.access_token.is_empty() || response.token_type.is_empty() {
            return Err(upstream("OAuth endpoint returned invalid JSON"));
        }
        let payload = OAuth21TokenPayload {
            access_token: std::mem::take(&mut response.access_token),
            refresh_token: response.refresh_token.take().filter(|t| !t.is_empty()),
            token_type: std::mem::take(&mut response.token_type),
            scope: response.scope.take(),
            expires_at_ms: response
                .expires_in
                .map(|secs| now_ms.saturating_add(secs.saturating_mul(1000))),
        };
        validate_tokens(&payload)?;
        if payload
            .expires_at_ms
            .is_some_and(|expires| expires <= now_ms)
        {
            return Err(upstream(
                "Authorization server returned an expired access token",
            ));
        }
        Ok(payload)
    }
}

/// Whether an authorization server takes a metadata document URL from a client without a
/// secret, which is all MAST's document offers. A missing list of methods means
/// `client_secret_basic` (RFC 8414 section 2).
///
/// Every server sees the same `client_id` and redirect URI, so only `iss` tells their
/// responses apart (RFC 9700 section 4.4). Without it, each server gets its own client.
fn accepts_metadata_document(metadata: &DiscoveredOAuthMetadata) -> bool {
    metadata.client_id_metadata_document_supported
        && metadata.authorization_response_iss_parameter_supported
        && metadata
            .token_endpoint_auth_methods_supported
            .iter()
            .flatten()
            .any(|method| method == "none")
}

fn document_client(
    document: ClientMetadataDocument,
    metadata: &DiscoveredOAuthMetadata,
    scopes: &[String],
) -> RegisteredClient {
    RegisteredClient {
        client: OAuth21ClientSecretPayload {
            client_id: document.client_id,
            client_secret: None,
            authorization_endpoint: metadata.authorization_endpoint.clone(),
            token_endpoint: metadata.token_endpoint.clone(),
            issuer: Some(metadata.issuer.clone()),
            scopes: scopes.to_vec(),
            basic_auth: false,
        },
        basic_auth: false,
        registration_kind: RegistrationKind::Cimd,
    }
}

pub(super) fn validate_tokens(tokens: &OAuth21TokenPayload) -> MastResult<()> {
    // Allow any visible non-whitespace ASCII token (0x21..=0x7e, e.g. Cloudflare's
    // colon-delimited `<user>:<grant>:<secret>` opaque tokens) while rejecting
    // spaces, control bytes (CR/LF header injection), and non-ASCII.
    if !tokens.token_type.eq_ignore_ascii_case("bearer")
        || tokens.access_token.is_empty()
        || tokens.refresh_token.as_ref().is_some_and(String::is_empty)
        || !tokens
            .access_token
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
    {
        return Err(MastError::UpstreamAuth("Invalid OAuth bearer token".into()));
    }
    Ok(())
}

fn form_encode(value: &str) -> SecretString {
    SecretString::new(url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>())
}

fn metadata_url(base: &Url, suffix: &str, prefix: bool) -> Url {
    let mut url = base.clone();
    let path = base.path().trim_end_matches('/');
    url.set_path(&if prefix {
        format!("/.well-known/{suffix}{path}")
    } else {
        format!("{path}/.well-known/{suffix}")
    });
    url.set_query(None);
    url
}

fn resource_metadata_challenge(value: &str) -> Option<&str> {
    let (_, params) = value.split_once(' ')?;
    params.split(',').find_map(|param| {
        let (key, value) = param.trim().split_once('=')?;
        (key.trim().eq_ignore_ascii_case("resource_metadata"))
            .then(|| value.trim().strip_prefix('"')?.strip_suffix('"'))
            .flatten()
    })
}

async fn checked_send(request: GuardedRequest) -> MastResult<Response> {
    request
        .send()
        .await
        .map_err(|error| send_error(&error, "OAuth endpoint request failed"))
}

async fn read_json<T: DeserializeOwned>(response: Response) -> MastResult<T> {
    if !response.status().is_success() {
        return Err(upstream("OAuth endpoint refused the request"));
    }
    let bytes = crate::sse::bounded_bytes(response).await?;
    let bytes = SecretBytes::new(bytes);
    serde_json::from_slice(bytes.expose_secret())
        .map_err(|_| upstream("OAuth endpoint returned invalid JSON"))
}

/// Reads a discovery document: a JSON object with status 200 exactly (RFC 8414 section 3.2,
/// RFC 9728 section 3.2).
async fn read_metadata<T: DeserializeOwned>(response: Response) -> MastResult<T> {
    if response.status() != StatusCode::OK {
        return Err(upstream("OAuth metadata was not found"));
    }
    let bytes = crate::sse::bounded_bytes(response).await?;
    // The derived parsers would also take an array of the members' values.
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(upstream("OAuth metadata is not a JSON object"));
    }
    serde_json::from_slice(&bytes).map_err(|_| upstream("OAuth metadata is invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(access: &str, token_type: &str) -> OAuth21TokenPayload {
        OAuth21TokenPayload {
            access_token: access.into(),
            refresh_token: None,
            token_type: token_type.into(),
            scope: None,
            expires_at_ms: None,
        }
    }

    #[test]
    fn validate_tokens_accepts_colon_delimited_opaque_tokens() {
        assert!(validate_tokens(&token("user123:grant456:secret_token.v1", "bearer")).is_ok());
        assert!(validate_tokens(&token("eyJhbGciOiJSUzI1NiJ9.a.b", "Bearer")).is_ok());
    }

    #[test]
    fn validate_tokens_rejects_header_injection_and_whitespace() {
        assert!(validate_tokens(&token("", "Bearer")).is_err());
        assert!(validate_tokens(&token("abc def", "Bearer")).is_err());
        assert!(validate_tokens(&token("abc\r\nX-Injected: 1", "Bearer")).is_err());
        assert!(validate_tokens(&token("abc\n", "Bearer")).is_err());
        assert!(validate_tokens(&token("abc", "MAC")).is_err());
    }
}
