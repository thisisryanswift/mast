use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::StatusCode;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue, WWW_AUTHENTICATE};
use mast_core::*;
use mast_crypto::{
    EnvelopeAad, SealedRecord, VaultKeyRing, decrypt_blob, decrypt_record, encrypt_blob,
    encrypt_record, generate_session_token,
};
use mast_egress::{
    EgressClient, EgressClientPool, EgressPolicy, EgressTimeouts, GuardedRequest, embedded_ipv4,
};
use mast_store::Store;
use reqwest::Response;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, OwnedMutexGuard};
use url::Url;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::scopes::{advertised_scopes, presentable_scopes, requested_scopes, split_scopes};

const SUITE: CryptoSuiteId = CryptoSuiteId::XChaCha20Poly1305V1;
const FLOW_TTL_MS: i64 = 10 * 60 * 1000;
const REFRESH_WINDOW_MS: i64 = 60_000;
const OAUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// For a whole discovery that a User waits for, which takes up to six requests.
const SCOPE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// For the check afterwards, which may have to wait for an edit or a token refresh.
const SCOPE_RECHECK_TIMEOUT: Duration = Duration::from_secs(10);
const ROTATION_RETRIES: u32 = 20;
const ROTATION_RETRY_DELAY: Duration = Duration::from_millis(25);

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
    fn is_same(&self, other: &Self) -> bool {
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

// Keep the client of an enrollment without a static one (`dcr` or `cimd`) and its
// rotated tokens in one atomic Credential. Static client configuration stays a separate Credential.
#[derive(Deserialize, Serialize)]
struct StoredTokens {
    #[serde(flatten)]
    tokens: OAuth21TokenPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dynamic_client: Option<RegisteredClient>,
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

#[derive(Deserialize, Serialize)]
struct RegisteredClient {
    client: OAuth21ClientSecretPayload,
    basic_auth: bool,
    #[serde(default)]
    registration_kind: RegistrationKind,
}

/// MAST's own public Client ID Metadata Document, served at its `client_id`. It is the same
/// for every User and Vault, so it must never hold anything private.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClientMetadataDocument {
    pub client_id: String,
    pub client_name: &'static str,
    pub client_uri: String,
    pub redirect_uris: [String; 1],
    pub grant_types: [&'static str; 2],
    pub response_types: [&'static str; 1],
    pub token_endpoint_auth_method: &'static str,
}

impl ClientMetadataDocument {
    /// `None` unless `public_base_url` is an `https://` URL that could be reached from
    /// elsewhere. Whether an authorization server really can reach it is not known here.
    pub fn new(public_base_url: &str) -> Option<Self> {
        let base = endpoint_url(public_base_url).ok()?;
        let local = match base.host()? {
            url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_unspecified(),
            url::Host::Ipv6(ip) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || embedded_ipv4(ip).iter().any(|ip| ip.is_loopback())
            }
            url::Host::Domain(name) => {
                let name = name.trim_end_matches('.');
                name == "localhost" || name.ends_with(".localhost")
            }
        };
        if base.scheme() != "https" || base.query().is_some() || local {
            return None;
        }
        let base = base.as_str().trim_end_matches('/');
        Some(Self {
            client_id: format!("{base}/oauth/client-metadata.json"),
            client_name: "MAST",
            client_uri: base.to_owned(),
            redirect_uris: [format!("{base}/oauth/callback")],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
        })
    }
}

#[derive(Deserialize, Serialize)]
struct PendingClient {
    registration: RegisteredClient,
    dynamic: bool,
    issuer_required: bool,
    #[serde(default = "default_true")]
    include_resource: bool,
    resource: String,
    redirect_uri: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

fn normalized_service_allowed_hosts(service: &Service) -> Vec<String> {
    let mut hosts: Vec<String> = serde_json::from_str::<serde_json::Value>(&service.config_json)
        .ok()
        .and_then(|v| v["allowed_hosts"].as_array().cloned())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
        .filter(|s| !s.is_empty())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// The egress settings an Admin stored on a Service (`allow_cidrs`, `allow_loopback`).
/// Without any, only public addresses are reachable. The same policy covers the Service's
/// authorization server: a private Service does not make a private one acceptable.
pub fn service_egress_policy(service: &Service) -> MastResult<EgressPolicy> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct EgressConfig {
        allow_cidrs: Vec<String>,
        allow_loopback: bool,
    }
    let config: EgressConfig = serde_json::from_str(&service.config_json)
        .map_err(|_| MastError::Validation("Invalid Service egress configuration".into()))?;
    EgressPolicy::parse(&config.allow_cidrs, config.allow_loopback)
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

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct StaticSecretPayload {
    pub header_name: Option<String>,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthCallbackMode {
    ServerCallback,
    PasteRedirect,
}

/// What the User chose for one enrollment.
#[derive(Clone, Copy, Debug)]
pub struct OAuthFlowOptions<'a> {
    pub callback_mode: OAuthCallbackMode,
    pub public_base_url: &'a str,
    pub custom_redirect_uri: Option<&'a str>,
    pub scopes: &'a [String],
    /// Register dynamically even if the authorization server supports metadata documents,
    /// because it cannot reach this MAST to fetch one.
    pub prefer_dcr: bool,
}

#[derive(Serialize)]
pub struct StartedOAuthFlow {
    pub state: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub callback_mode: OAuthCallbackMode,
    pub registration_method: RegistrationKind,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct CompletedOAuthFlow {
    pub service: Service,
    pub credential_id: CredentialId,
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

/// What a User can choose from before enrollment. Guidance only: an authorization server may
/// accept scopes it does not list, and may grant others than those requested.
#[derive(Debug)]
pub struct ScopeOptions {
    pub supported: Vec<String>,
    /// Scopes of the static OAuth client, requested when the User chooses none.
    pub configured: Vec<String>,
    /// `configured` is not all of them: the rest is invalid or beyond the limits. They are
    /// requested all the same.
    pub configured_truncated: bool,
    /// Why `supported` is unknown. Never contains anything the upstream sent.
    pub discovery_error: Option<String>,
}

/// Where a discovery gets the egress policy for each of its requests.
enum DiscoveryPolicy<'a> {
    /// The caller holds the Service's lock, or the Service is not saved yet.
    Fixed(&'a EgressPolicy),
    /// The caller does not hold the lock, so an Admin may narrow the policy meanwhile.
    Saved(&'a Service),
}

#[derive(Debug)]
pub struct UpstreamAuthHeader {
    pub header: Option<(HeaderName, HeaderValue)>,
    pub credential_id: Option<CredentialId>,
    generation: Option<[u8; 32]>,
}

impl UpstreamAuthHeader {
    fn new(credential: &Credential, name: HeaderName, value: &str) -> MastResult<Self> {
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| MastError::UpstreamAuth("Invalid upstream Credential header".into()))?;
        value.set_sensitive(true);
        Ok(Self {
            header: Some((name, value)),
            credential_id: Some(credential.id.clone()),
            generation: Some(generation(credential)),
        })
    }
}

/// Changes with every write of the Credential.
fn generation(credential: &Credential) -> [u8; 32] {
    Sha256::digest(&credential.ciphertext).into()
}

/// Proof of holding [`OAuthManager::lock_service_credentials`] for one Service.
pub struct ServiceCredentialGuard {
    service_id: ServiceId,
    _lock: OwnedMutexGuard<()>,
}

pub struct OAuthManager<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    egress: Arc<EgressClientPool>,
    service_locks: Mutex<HashMap<ServiceId, Weak<Mutex<()>>>>,
}

impl<S: Store + ?Sized> OAuthManager<S> {
    pub fn new(store: Arc<S>, keyring: Arc<VaultKeyRing>) -> MastResult<Self> {
        Ok(Self {
            store,
            keyring,
            egress: Arc::default(),
            service_locks: Mutex::default(),
        })
    }

    /// Replaces the outbound client pool, for example to use another DNS source. The
    /// pool applies each Service's egress policy whatever it is built from.
    pub fn with_egress_pool(mut self, egress: EgressClientPool) -> Self {
        self.egress = Arc::new(egress);
        self
    }

    /// The client for one egress policy. MCP and OAuth requests of a Service share it.
    pub(crate) fn client(&self, policy: &EgressPolicy) -> MastResult<EgressClient> {
        self.egress.client(policy, EgressTimeouts::default())
    }

    async fn service_lock(&self, id: &ServiceId) -> Arc<Mutex<()>> {
        let mut locks = self.service_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id.clone(), Arc::downgrade(&lock));
        lock
    }

    /// Excludes token refreshes, OAuth callbacks, and Credential writes for a Service.
    /// Hold it across every read-modify-write of the Service row, so that no edit writes
    /// back an endpoint, or keeps a Credential, that another one just replaced.
    pub async fn lock_service_credentials(&self, id: &ServiceId) -> ServiceCredentialGuard {
        ServiceCredentialGuard {
            service_id: id.clone(),
            _lock: self.service_lock(id).await.lock_owned().await,
        }
    }

    /// Reloads a Service whose lock the caller holds. An Admin may have narrowed its egress
    /// policy since `seen` was read. Fails if it is gone, disabled, or another endpoint.
    async fn reload_locked(
        &self,
        guard: &ServiceCredentialGuard,
        seen: &Service,
    ) -> MastResult<Service> {
        let current = self
            .store
            .get_service_by_id(&guard.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Service".into()))?;
        require_oauth(&current)?;
        if current.vault_id != seen.vault_id
            || current.service_kind != seen.service_kind
            || current.upstream_url != seen.upstream_url
        {
            return Err(MastError::Conflict(
                "Service endpoint changed; retry".into(),
            ));
        }
        Ok(current)
    }

    /// Takes the policy explicitly because the Service may not have been saved yet.
    pub async fn discover_metadata(
        &self,
        upstream_url: &str,
        policy: &EgressPolicy,
    ) -> MastResult<DiscoveredOAuthMetadata> {
        self.discover(upstream_url, &DiscoveryPolicy::Fixed(policy))
            .await
    }

    /// Prepares one discovery request under the policy in force now. For a saved Service this
    /// waits for an edit in progress and fails if the Service is gone, disabled or moved, so
    /// that no request is prepared under a policy whose replacement was already confirmed.
    async fn discovery_get(
        &self,
        policy: &DiscoveryPolicy<'_>,
        url: Url,
    ) -> MastResult<GuardedRequest> {
        let client = match policy {
            DiscoveryPolicy::Fixed(policy) => self.client(policy)?,
            DiscoveryPolicy::Saved(service) => {
                let guard = self.lock_service_credentials(&service.id).await;
                let current = self.reload_locked(&guard, service).await?;
                self.client(&service_egress_policy(&current)?)?
            }
        };
        Ok(client.get(url)?.timeout(OAUTH_TIMEOUT))
    }

    async fn discover(
        &self,
        upstream_url: &str,
        policy: &DiscoveryPolicy<'_>,
    ) -> MastResult<DiscoveredOAuthMetadata> {
        #[derive(Deserialize)]
        struct ResourceMetadata {
            resource: String,
            authorization_servers: Vec<String>,
            #[serde(default, deserialize_with = "advertised_scopes")]
            scopes_supported: Vec<String>,
        }

        let resource = endpoint_url(upstream_url)?;
        require_secure_discovery(&resource, &resource)?;
        let well_known = metadata_url(&resource, "oauth-protected-resource", true);
        let response = checked_send(self.discovery_get(policy, well_known).await?).await;
        let metadata: ResourceMetadata = match response {
            Ok(response) if response.status() == StatusCode::OK => read_metadata(response).await?,
            // Refused by policy, not missing: do not try the same host another way.
            Err(error @ MastError::Forbidden(_)) => return Err(error),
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

    /// Looks up the scopes to offer for a Service. Failed discovery is reported in the result,
    /// because a static client does not need it and scopes can be entered by hand. A locked
    /// Vault or an unreadable Service configuration is an error, as it is for enrollment.
    pub async fn scope_options(&self, service: &Service) -> MastResult<ScopeOptions> {
        require_oauth(service)?;
        let client = self.read_oauth_client(service).await?;
        let resource = service_endpoint(service)?;
        // Refuse an unreadable policy instead of reporting it as failed discovery.
        service_egress_policy(service)?;
        let saved = DiscoveryPolicy::Saved(service);
        let discovery = self.discover(resource.as_str(), &saved);
        let found = tokio::time::timeout(SCOPE_DISCOVERY_TIMEOUT, discovery).await;
        // Whatever came of it: never describe an endpoint or a client that was replaced
        // meanwhile, because enrollment would use the new one.
        tokio::time::timeout(SCOPE_RECHECK_TIMEOUT, async {
            let guard = self.lock_service_credentials(&service.id).await;
            let current = self.reload_locked(&guard, service).await?;
            let current = self.read_oauth_client_locked(&guard, &current).await?;
            let unchanged = match (&client, &current) {
                (Some(before), Some(now)) => before.is_same(now),
                (before, now) => before.is_none() && now.is_none(),
            };
            unchanged.then_some(()).ok_or_else(|| {
                MastError::Conflict("The Service's OAuth client changed; retry".into())
            })
        })
        .await
        .map_err(|_| MastError::Conflict("The Service is being changed; retry".into()))??;
        let (supported, discovery_error) = match found {
            Ok(Ok(metadata)) => (metadata.scopes_supported, None),
            Ok(Err(MastError::Upstream(reason) | MastError::Validation(reason))) => {
                (Vec::new(), Some(reason))
            }
            Ok(Err(MastError::Forbidden(_))) => {
                let reason = "OAuth discovery is blocked by the Service's egress policy";
                (Vec::new(), Some(reason.into()))
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => (Vec::new(), Some("OAuth discovery timed out".into())),
        };
        let (configured, configured_truncated) = client.map_or_else(Default::default, |client| {
            presentable_scopes(&client.scopes)
        });
        Ok(ScopeOptions {
            supported,
            configured,
            configured_truncated,
            discovery_error,
        })
    }

    async fn discover_issuer(
        &self,
        issuer: &str,
        resource: &Url,
        policy: &DiscoveryPolicy<'_>,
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

    async fn register_client(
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

    /// `scopes` are requested exactly as given. Empty leaves the choice to the static client's
    /// configuration or, without any, to the provider.
    pub async fn start_oauth_flow(
        &self,
        service: &Service,
        user_id: &UserId,
        options: OAuthFlowOptions<'_>,
    ) -> MastResult<StartedOAuthFlow> {
        let OAuthFlowOptions {
            callback_mode,
            public_base_url,
            custom_redirect_uri,
            scopes,
            prefer_dcr,
        } = options;
        require_oauth(service)?;
        let scopes = &requested_scopes(scopes)?;
        let vault = self.vault(service).await?;
        if !self
            .store
            .get_vault_member(&vault.id, user_id)
            .await?
            .is_some_and(|member| member.role.can_edit_services())
        {
            return Err(MastError::Forbidden(
                "Vault owner or editor role required".into(),
            ));
        }
        let redirect_uri = match callback_mode {
            OAuthCallbackMode::ServerCallback => {
                let base = endpoint_url(public_base_url)?;
                if base.scheme() != "https" || base.query().is_some() {
                    return Err(MastError::Validation(
                        "Invalid HTTPS callback base URL".into(),
                    ));
                }
                format!("{}/oauth/callback", base.as_str().trim_end_matches('/'))
            }
            OAuthCallbackMode::PasteRedirect => {
                let url =
                    endpoint_url(custom_redirect_uri.unwrap_or("http://127.0.0.1:0/callback"))?;
                if url.query().is_some() || (url.scheme() != "https" && !loopback(&url)) {
                    return Err(MastError::Validation("Invalid paste redirect URI".into()));
                }
                url.into()
            }
        };
        let guard = self.lock_service_credentials(&service.id).await;
        let service = &self.reload_locked(&guard, service).await?;
        self.keyring.get(&service.vault_id)?;
        let resource = service_endpoint(service)?;
        let (registration, dynamic, issuer_required) = match self
            .read_payload::<OAuth21ClientSecretPayload>(service, CredentialKind::Oauth21Client)
            .await?
        {
            Some((_, client)) => {
                if client.basic_auth && client.client_secret.as_deref().is_none_or(str::is_empty) {
                    return Err(MastError::Validation(
                        "OAuth client_secret_basic requires a client_secret".into(),
                    ));
                }
                let basic_auth = client.basic_auth;
                let registration = RegisteredClient {
                    client,
                    basic_auth,
                    registration_kind: RegistrationKind::Static,
                };
                (registration, false, false)
            }
            None => {
                let policy = service_egress_policy(service)?;
                let metadata = self.discover_metadata(resource.as_str(), &policy).await?;
                // The document lists one redirect URI, so no other can be used with it.
                let document = ClientMetadataDocument::new(public_base_url).filter(|document| {
                    !prefer_dcr
                        && matches!(callback_mode, OAuthCallbackMode::ServerCallback)
                        && document.redirect_uris[0] == redirect_uri
                });
                let registration = match document {
                    Some(document) if accepts_metadata_document(&metadata) => {
                        document_client(document, &metadata, scopes)
                    }
                    _ => {
                        self.register_client(&metadata, &redirect_uri, scopes, &policy)
                            .await?
                    }
                };
                (
                    registration,
                    true,
                    metadata.authorization_response_iss_parameter_supported,
                )
            }
        };
        let registration_method = registration.registration_kind;
        let include_resource = service.service_kind == ServiceKind::McpRemote;
        let pending = PendingClient {
            registration,
            dynamic,
            issuer_required,
            include_resource,
            resource: resource.to_string(),
            redirect_uri: redirect_uri.clone(),
            allowed_hosts: normalized_service_allowed_hosts(service),
        };
        let client = &pending.registration.client;
        require_secure_discovery(&resource, &endpoint_url(&client.authorization_endpoint)?)?;
        require_secure_discovery(&resource, &endpoint_url(&client.token_endpoint)?)?;
        // Also entries of tabs or other whitespace, from before scopes were validated on save.
        let blank = client.scopes.iter().all(|entry| entry.trim().is_empty());
        if scopes.is_empty() && blank && !client.scopes.is_empty() {
            return Err(MastError::Validation(
                "The OAuth client's configured scopes are blank; edit them first".into(),
            ));
        }
        let configured = split_scopes(&client.scopes);
        let scopes = if scopes.is_empty() {
            &configured
        } else {
            scopes
        };
        let (state, _) = generate_session_token();
        let (verifier, _) = generate_session_token();
        let state = state.expose_secret();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose_secret()));
        let key = self.keyring.get(&service.vault_id)?;
        let key_version = key_version(key.kek_version)?;
        let seal = |field, secret: &str| {
            encrypt_blob(
                &key,
                &flow_aad(service, state, field),
                key_version,
                secret.as_bytes(),
            )
        };
        // Freeze the registration used by this flow. The winning callback installs its
        // Credential, so a separate DCR enrollment cannot overwrite an active token's client.
        let encoded = encode_secret(&pending)?;
        let client_secret_enc = encrypt_blob(
            &key,
            &flow_aad(service, state, "oauth_client"),
            key_version,
            encoded.expose_secret(),
        )?;
        let timestamp = now_ms();
        let flow = OAuthPendingFlow {
            state: state.to_owned(),
            service_id: service.id.clone(),
            initiated_by_user: user_id.clone(),
            pkce_verifier_enc: seal("pkce_verifier", verifier.expose_secret())?,
            redirect_uri: redirect_uri.clone(),
            issuer: client.issuer.clone(),
            token_endpoint: client.token_endpoint.clone(),
            client_id: client.client_id.clone(),
            client_secret_enc: Some(client_secret_enc),
            expires_at: timestamp + FLOW_TTL_MS,
            created_at: timestamp,
        };
        let mut authorize = endpoint_url(&client.authorization_endpoint)?;
        if authorize.query_pairs().any(|(k, _)| {
            matches!(
                k.as_ref(),
                "response_type"
                    | "client_id"
                    | "redirect_uri"
                    | "state"
                    | "code_challenge"
                    | "code_challenge_method"
                    | "scope"
                    | "resource"
            )
        }) {
            return Err(MastError::Validation(
                "Authorization URL must not pre-specify reserved OAuth parameters".into(),
            ));
        }
        {
            let mut pairs = authorize.query_pairs_mut();
            pairs
                .append_pair("response_type", "code")
                .append_pair("client_id", &client.client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("state", state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if pending.include_resource {
                pairs.append_pair("resource", resource.as_str());
            }
            if !scopes.is_empty() {
                pairs.append_pair("scope", &scopes.join(" "));
            }
        }
        self.store.create_oauth_flow(&flow).await?;
        Ok(StartedOAuthFlow {
            state: flow.state,
            authorize_url: authorize.into(),
            redirect_uri,
            callback_mode,
            registration_method,
            expires_at: flow.expires_at,
        })
    }

    pub async fn complete_oauth_callback(
        &self,
        state: &str,
        code: &str,
        iss: Option<&str>,
        now_ms: i64,
    ) -> MastResult<CompletedOAuthFlow> {
        if state.is_empty() || code.is_empty() {
            return Err(MastError::Validation(
                "OAuth state and code are required".into(),
            ));
        }
        let flow = self
            .store
            .consume_oauth_flow(state)
            .await?
            .filter(|flow| flow.expires_at > now_ms)
            .ok_or_else(|| MastError::Unauthorized("Invalid or expired OAuth state".into()))?;
        if iss.is_some() && flow.issuer.is_some() && iss != flow.issuer.as_deref() {
            return Err(MastError::Unauthorized("OAuth issuer mismatch".into()));
        }
        // Lock before loading the Service so its endpoint cannot change underneath us.
        let _lock = self.lock_service_credentials(&flow.service_id).await;
        let service = self
            .store
            .get_service_by_id(&flow.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Service".into()))?;
        require_oauth(&service)?;
        let vault = self.vault(&service).await?;
        if !self
            .store
            .get_vault_member(&vault.id, &flow.initiated_by_user)
            .await?
            .is_some_and(|member| member.role.can_edit_services())
        {
            return Err(MastError::Forbidden(
                "Vault owner or editor role required".into(),
            ));
        }
        let key = self.keyring.get(&service.vault_id)?;
        let verifier = decrypt_blob(
            &key,
            &flow_aad(&service, state, "pkce_verifier"),
            &flow.pkce_verifier_enc,
        )?;
        let verifier = std::str::from_utf8(verifier.expose_secret())
            .map_err(|_| MastError::Crypto("Invalid PKCE verifier".into()))?;
        let encrypted = flow
            .client_secret_enc
            .as_deref()
            .ok_or_else(|| MastError::Crypto("Missing pending OAuth client".into()))?;
        let pending: PendingClient = decode_secret(decrypt_blob(
            &key,
            &flow_aad(&service, state, "oauth_client"),
            encrypted,
        )?)?;
        let client = &pending.registration.client;
        if client.issuer != flow.issuer
            || client.token_endpoint != flow.token_endpoint
            || client.client_id != flow.client_id
        {
            return Err(MastError::Crypto("Pending OAuth client mismatch".into()));
        }
        let shared_client = pending.registration.registration_kind == RegistrationKind::Cimd;
        if (pending.issuer_required || shared_client)
            && (iss.is_none() || iss != flow.issuer.as_deref())
        {
            return Err(MastError::Unauthorized(
                "Required OAuth issuer is missing or wrong".into(),
            ));
        }
        let resource = service_endpoint(&service)?;
        if pending.resource != resource.as_str()
            || flow.redirect_uri != pending.redirect_uri
            || pending.allowed_hosts != normalized_service_allowed_hosts(&service)
        {
            return Err(MastError::Conflict(
                "OAuth endpoints or allowed hosts changed during enrollment; restart OAuth".into(),
            ));
        }
        if pending.dynamic {
            if self
                .store
                .get_credential_for_service(&service, CredentialKind::Oauth21Client)
                .await?
                .is_some()
            {
                return Err(MastError::Conflict(
                    "Static OAuth client was configured during enrollment; restart OAuth".into(),
                ));
            }
        } else {
            let (_, configured): (_, OAuth21ClientSecretPayload) = self
                .required_payload(&service, CredentialKind::Oauth21Client)
                .await?;
            if !configured.is_same(client) {
                return Err(MastError::Conflict(
                    "OAuth client changed during enrollment; restart OAuth".into(),
                ));
            }
        }
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &flow.redirect_uri),
            ("code_verifier", verifier),
        ];
        if pending.include_resource {
            form.push(("resource", resource.as_str()));
        }
        let tokens = self
            .exchange(&service, &pending.registration, &resource, &form, now_ms)
            .await?;
        let expires = tokens.expires_at_ms;
        let record = StoredTokens {
            tokens,
            dynamic_client: pending.dynamic.then_some(pending.registration),
        };
        let credential = self
            .write_payload(
                &service,
                CredentialKind::Oauth21Tokens,
                &record,
                expires,
                now_ms,
            )
            .await?;
        Ok(CompletedOAuthFlow {
            service,
            credential_id: credential.id,
        })
    }

    pub async fn complete_paste_redirect(
        &self,
        expected_state: &str,
        pasted_redirect_url: &str,
        now_ms: i64,
    ) -> MastResult<CompletedOAuthFlow> {
        let url = endpoint_url(pasted_redirect_url)?;
        let mut query = HashMap::new();
        for (key, value) in url.query_pairs() {
            if matches!(key.as_ref(), "code" | "state" | "iss" | "error")
                && query
                    .insert(key, SecretString::new(value.into_owned()))
                    .is_some()
            {
                return Err(MastError::Validation(
                    "Duplicate OAuth redirect parameter".into(),
                ));
            }
        }
        let get = |key: &str| query.get(key).map(SecretString::expose_secret);
        if get("state") != Some(expected_state) {
            return Err(MastError::Unauthorized("OAuth state mismatch".into()));
        }
        if get("error").is_some() {
            return Err(MastError::Unauthorized(
                "Authorization server refused OAuth enrollment".into(),
            ));
        }
        let code = get("code").ok_or_else(|| MastError::Validation("Missing OAuth code".into()))?;
        self.complete_oauth_callback(expected_state, code, get("iss"), now_ms)
            .await
    }

    /// Validates that `expected_state` belongs to `expected_service_id` and `expected_user_id`
    /// BEFORE consuming the pending flow or exchanging/persisting any tokens.
    pub async fn complete_paste_redirect_for_service(
        &self,
        expected_service_id: &ServiceId,
        expected_user_id: &UserId,
        expected_state: &str,
        pasted_redirect_url: &str,
        now_ms: i64,
    ) -> MastResult<CompletedOAuthFlow> {
        let pending = self
            .store
            .get_oauth_flow(expected_state)
            .await?
            .ok_or_else(|| MastError::Unauthorized("Unknown or expired OAuth state".into()))?;
        if pending.expires_at <= now_ms {
            let _ = self.store.consume_oauth_flow(expected_state).await;
            return Err(MastError::Unauthorized("OAuth state expired".into()));
        }
        if &pending.service_id != expected_service_id
            || &pending.initiated_by_user != expected_user_id
        {
            return Err(MastError::Forbidden(
                "OAuth state does not belong to this service or user".into(),
            ));
        }
        self.complete_paste_redirect(expected_state, pasted_redirect_url, now_ms)
            .await
    }

    pub async fn get_valid_upstream_auth_header(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<UpstreamAuthHeader> {
        self.keyring.get(&service.vault_id)?;
        match service.auth_mode {
            AuthMode::Oauth21 => {
                let resource = service_endpoint(service)?;
                require_secure_discovery(&resource, &resource)?;
                let (credential, record) = self.tokens(service).await?;
                let auth = bearer(&credential, &record.tokens.access_token)?;
                if expiring(&record.tokens, now_ms) {
                    return self.refresh(service, now_ms, auth.generation, false).await;
                }
                Ok(auth)
            }
            AuthMode::StaticBearer | AuthMode::StaticHeader => {
                let (credential, secret): (_, StaticSecretPayload) = self
                    .required_payload(service, CredentialKind::StaticSecret)
                    .await?;
                if credential
                    .expires_at
                    .is_some_and(|expires| expires <= now_ms)
                {
                    return Err(MastError::UpstreamAuth(
                        "Expired upstream Credential".into(),
                    ));
                }
                if service.auth_mode == AuthMode::StaticBearer {
                    return bearer(&credential, &secret.value);
                }
                let name = secret
                    .header_name
                    .as_ref()
                    .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
                    .ok_or_else(|| {
                        MastError::UpstreamAuth("Invalid static Credential header".into())
                    })?;
                if reserved_header(&name) || secret.value.is_empty() {
                    return Err(MastError::UpstreamAuth(
                        "Invalid static Credential header".into(),
                    ));
                }
                UpstreamAuthHeader::new(&credential, name, &secret.value)
            }
            AuthMode::None => Ok(UpstreamAuthHeader {
                header: None,
                credential_id: None,
                generation: None,
            }),
            _ => Err(MastError::UpstreamAuth(
                "Unsupported MCP authentication mode".into(),
            )),
        }
    }

    /// Returns the current OAuth 2.1 access token for a Service, refreshing it
    /// first when it is expired or about to expire.
    ///
    /// Works for every Service kind with `auth_mode = oauth21` (`mcp_remote` and
    /// `http_upstream`), so the HTTP broker can inject bearer tokens with the same
    /// singleflight refresh-token rotation as the MCP gateway.
    pub async fn get_valid_access_token(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<(CredentialId, Zeroizing<String>)> {
        require_oauth(service)?;
        self.keyring.get(&service.vault_id)?;
        let resource = service_endpoint(service)?;
        require_secure_discovery(&resource, &resource)?;
        let (credential, record) = self.tokens(service).await?;
        if !expiring(&record.tokens, now_ms) {
            return Ok((
                credential.id.clone(),
                Zeroizing::new(record.tokens.access_token.clone()),
            ));
        }
        let observed: [u8; 32] = Sha256::digest(&credential.ciphertext).into();
        drop(record);
        self.refresh(service, now_ms, Some(observed), false).await?;
        let (credential, record) = self.tokens(service).await?;
        Ok((
            credential.id.clone(),
            Zeroizing::new(record.tokens.access_token.clone()),
        ))
    }

    /// Forces a refresh after an upstream rejected `rejected_token`
    /// access token, unless another caller already rotated it (singleflight).
    pub async fn refresh_access_token_after_unauthorized(
        &self,
        service: &Service,
        rejected_token: &str,
        now_ms: i64,
    ) -> MastResult<(CredentialId, Zeroizing<String>)> {
        require_oauth(service)?;
        self.keyring.get(&service.vault_id)?;
        let (credential, record) = self.tokens(service).await?;
        let observed: Option<[u8; 32]> = (record.tokens.access_token == rejected_token)
            .then(|| Sha256::digest(&credential.ciphertext).into());
        drop(record);
        if observed.is_some() {
            self.refresh(service, now_ms, observed, true).await?;
        }
        let (credential, record) = self.tokens(service).await?;
        Ok((
            credential.id.clone(),
            Zeroizing::new(record.tokens.access_token.clone()),
        ))
    }

    pub async fn refresh_after_unauthorized(
        &self,
        service: &Service,
        rejected: &UpstreamAuthHeader,
        now_ms: i64,
    ) -> MastResult<UpstreamAuthHeader> {
        require_oauth(service)?;
        let generation = rejected
            .generation
            .ok_or_else(|| MastError::UpstreamAuth("Missing rejected OAuth Credential".into()))?;
        self.refresh(service, now_ms, Some(generation), true).await
    }

    /// Fails unless `auth` still is the Service's stored OAuth token. Replacing the OAuth
    /// client deletes the token without changing the Service row.
    pub(crate) async fn require_current_token(
        &self,
        guard: &ServiceCredentialGuard,
        service: &Service,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<()> {
        if guard.service_id != service.id {
            return Err(MastError::Internal("Wrong Service lock".into()));
        }
        let stored = self
            .store
            .get_credential_for_service(service, CredentialKind::Oauth21Tokens)
            .await?
            .ok_or_else(|| upstream_auth("Missing upstream Credential"))?;
        if auth.credential_id.as_ref() != Some(&stored.id)
            || auth.generation != Some(generation(&stored))
        {
            return Err(MastError::Conflict(
                "Upstream Credential changed; retry".into(),
            ));
        }
        Ok(())
    }

    async fn refresh(
        &self,
        service: &Service,
        now_ms: i64,
        observed: Option<[u8; 32]>,
        forced: bool,
    ) -> MastResult<UpstreamAuthHeader> {
        let guard = self.lock_service_credentials(&service.id).await;
        let service = &self.reload_locked(&guard, service).await?;
        let (credential, record) = self.tokens(service).await?;
        let StoredTokens {
            tokens,
            dynamic_client,
        } = record;
        let current = bearer(&credential, &tokens.access_token)?;
        let expires = tokens.expires_at_ms;
        let expired = expires.is_some_and(|expiry| expiry <= now_ms);
        if !expired && (current.generation != observed || (!forced && !expiring(&tokens, now_ms))) {
            return Ok(current);
        }
        let Some(refresh_token) = tokens.refresh_token.as_deref() else {
            if !forced && !expired {
                return Ok(current);
            }
            return Err(MastError::UpstreamAuth(
                "OAuth refresh token unavailable".into(),
            ));
        };
        let static_client;
        let client = if let Some(client) = &dynamic_client {
            client
        } else {
            let (_, configured): (_, OAuth21ClientSecretPayload) = self
                .required_payload(service, CredentialKind::Oauth21Client)
                .await?;
            let basic_auth = configured.basic_auth;
            static_client = RegisteredClient {
                client: configured,
                basic_auth,
                registration_kind: RegistrationKind::Static,
            };
            &static_client
        };
        let resource = service_endpoint(service)?;
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if service.service_kind == ServiceKind::McpRemote {
            form.push(("resource", resource.as_str()));
        }
        let mut replacement = self
            .exchange(service, client, &resource, &form, now_ms)
            .await?;
        if replacement.refresh_token.is_none() {
            replacement.refresh_token = Some(refresh_token.to_owned());
        }
        if replacement.scope.is_none() {
            replacement.scope.clone_from(&tokens.scope);
        }
        let expires = replacement.expires_at_ms;
        let record = StoredTokens {
            tokens: replacement,
            dynamic_client,
        };
        let credential = self
            .write_payload(
                service,
                CredentialKind::Oauth21Tokens,
                &record,
                expires,
                now_ms,
            )
            .await?;
        bearer(&credential, &record.tokens.access_token)
    }

    async fn exchange(
        &self,
        service: &Service,
        registration: &RegisteredClient,
        resource: &Url,
        form: &[(&str, &str)],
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
        require_secure_discovery(resource, &endpoint)?;
        let mut form = form.to_vec();
        let mut request = self
            .client(&service_egress_policy(service)?)?
            .post(endpoint)?
            .timeout(OAUTH_TIMEOUT);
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

    async fn tokens(&self, service: &Service) -> MastResult<(Credential, StoredTokens)> {
        let (credential, record): (_, StoredTokens) = self
            .required_payload(service, CredentialKind::Oauth21Tokens)
            .await?;
        validate_tokens(&record.tokens)?;
        if credential.expires_at != record.tokens.expires_at_ms {
            return Err(MastError::Crypto("OAuth Credential expiry mismatch".into()));
        }
        Ok((credential, record))
    }

    async fn vault(&self, service: &Service) -> MastResult<Vault> {
        self.store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault".into()))
    }

    async fn required_payload<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<(Credential, T)> {
        self.read_payload(service, kind)
            .await?
            .ok_or_else(|| MastError::UpstreamAuth("Missing upstream Credential".into()))
    }

    async fn read_payload<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<(Credential, T)>> {
        self.read_payload_inner(service, kind, true).await
    }

    async fn peek_payload<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<(Credential, T)>> {
        self.read_payload_inner(service, kind, false).await
    }

    async fn read_payload_inner<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
        touch_idle: bool,
    ) -> MastResult<Option<(Credential, T)>> {
        // Report a locked Vault before a missing Credential.
        if touch_idle {
            self.keyring.get(&service.vault_id)?;
        } else {
            self.keyring.peek(&service.vault_id)?;
        }
        let Some(mut credential) = self.store.get_credential_for_service(service, kind).await?
        else {
            return Ok(None);
        };
        if credential.vault_id != service.vault_id
            || credential.service_id != service.id
            || credential.credential_kind != kind
        {
            return Err(MastError::Crypto(
                "Upstream Credential binding mismatch".into(),
            ));
        }
        let key = if touch_idle {
            self.keyring
                .get_version(&service.vault_id, credential.key_version)?
        } else {
            self.keyring
                .peek_version(&service.vault_id, credential.key_version)?
        };
        let sealed = SealedRecord {
            wrapped_dek: std::mem::take(&mut credential.wrapped_dek),
            ciphertext: std::mem::take(&mut credential.ciphertext),
        };
        let payload = decode_secret(decrypt_record(
            &key,
            &credential_envelope_aad(&credential)?,
            &sealed,
        )?)?;
        credential.wrapped_dek = sealed.wrapped_dek;
        credential.ciphertext = sealed.ciphertext;
        Ok(Some((credential, payload)))
    }

    /// Stores static or OAuth Credentials using the same AAD as gateway reads.
    /// Serialize writes for a Service through this manager.
    pub async fn store_credential<T: Serialize>(
        &self,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        let guard = self.lock_service_credentials(&service.id).await;
        self.store_credential_locked(&guard, service, kind, payload, expires_at, now_ms)
            .await
    }

    /// [`Self::store_credential`] for a caller that already holds the Service's lock.
    pub async fn store_credential_locked<T: Serialize>(
        &self,
        guard: &ServiceCredentialGuard,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        if guard.service_id != service.id {
            return Err(MastError::Internal("Wrong Service lock".into()));
        }
        self.write_payload(service, kind, payload, expires_at, now_ms)
            .await
    }

    /// Reads the decrypted static `Oauth21Client` payload under the Service's credential lock.
    pub async fn read_oauth_client_locked(
        &self,
        guard: &ServiceCredentialGuard,
        service: &Service,
    ) -> MastResult<Option<OAuth21ClientSecretPayload>> {
        if guard.service_id != service.id {
            return Err(MastError::Internal("Wrong Service lock".into()));
        }
        self.read_oauth_client(service).await
    }

    /// Reads the decrypted static `Oauth21Client` payload if the Vault is unlocked and a
    /// static client is configured. Does not extend the Vault's idle auto-lock timer.
    /// Never expose `client_secret` in DTOs or logs.
    pub async fn read_oauth_client(
        &self,
        service: &Service,
    ) -> MastResult<Option<OAuth21ClientSecretPayload>> {
        Ok(self
            .peek_payload::<OAuth21ClientSecretPayload>(service, CredentialKind::Oauth21Client)
            .await?
            .map(|(_, payload)| payload))
    }

    /// Returns whether an OAuth 2.1 Service can actually refresh its access token
    /// (`refresh_token` present AND either a stored dynamic client or static `Oauth21Client`
    /// is available). Does not extend the Vault's idle auto-lock timer. Never exposes tokens.
    pub async fn has_oauth_refresh_token(
        &self,
        service: &Service,
        has_static_client: bool,
    ) -> MastResult<Option<bool>> {
        Ok(self
            .peek_payload::<StoredTokens>(service, CredentialKind::Oauth21Tokens)
            .await?
            .map(|(_, record)| {
                record.tokens.refresh_token.is_some()
                    && (record.dynamic_client.is_some() || has_static_client)
            }))
    }

    /// Seals a Credential under the current Vault Key without committing to SQLite, so the
    /// caller can apply Credential and Service updates inside one atomic transaction.
    pub fn seal_credential_locked<T: Serialize>(
        &self,
        guard: &ServiceCredentialGuard,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        if guard.service_id != service.id {
            return Err(MastError::Internal("Wrong Service lock".into()));
        }
        let plaintext = encode_secret(payload)?;
        let key = self.keyring.get(&service.vault_id)?;
        let mut credential = Credential {
            id: CredentialId::new(),
            vault_id: service.vault_id.clone(),
            service_id: service.id.clone(),
            credential_kind: kind,
            suite_id: SUITE,
            key_version: key.kek_version,
            wrapped_dek: Vec::new(),
            ciphertext: Vec::new(),
            expires_at,
            created_at: now_ms,
            updated_at: now_ms,
        };
        let sealed = encrypt_record(
            &key,
            &credential_envelope_aad(&credential)?,
            plaintext.expose_secret(),
        )?;
        credential.wrapped_dek = sealed.wrapped_dek;
        credential.ciphertext = sealed.ciphertext;
        Ok(credential)
    }

    async fn write_payload<T: Serialize>(
        &self,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        let plaintext = encode_secret(payload)?;
        let mut retries = ROTATION_RETRIES;
        loop {
            // The version must come from the key, not the Vault row: they briefly differ
            // while a rotation is being published.
            let key = self.keyring.get(&service.vault_id)?;
            let mut credential = Credential {
                id: CredentialId::new(),
                vault_id: service.vault_id.clone(),
                service_id: service.id.clone(),
                credential_kind: kind,
                suite_id: SUITE,
                key_version: key.kek_version,
                wrapped_dek: Vec::new(),
                ciphertext: Vec::new(),
                expires_at,
                created_at: now_ms,
                updated_at: now_ms,
            };
            let sealed = encrypt_record(
                &key,
                &credential_envelope_aad(&credential)?,
                plaintext.expose_secret(),
            )?;
            credential.wrapped_dek = sealed.wrapped_dek;
            credential.ciphertext = sealed.ciphertext;
            // On replace, the Store keeps the original ID and creation time.
            let stored = self
                .store
                .upsert_credential(&credential, service.upstream_url.as_deref())
                .await;
            match stored {
                // The upstream may already have invalidated the previous refresh token, so
                // wait out a rotation instead of dropping its replacement.
                Err(MastError::Conflict(_))
                    if retries > 0 && self.vault(service).await?.kek_version != key.kek_version =>
                {
                    retries -= 1;
                    tokio::time::sleep(ROTATION_RETRY_DELAY).await;
                }
                result => return result,
            }
        }
    }
}

/// Bind to the stable Service and Credential kind slot that the Store upserts atomically.
pub fn credential_envelope_aad(credential: &Credential) -> MastResult<EnvelopeAad<'_>> {
    Ok(EnvelopeAad {
        schema_v: 1,
        suite_id: credential.suite_id.clone(),
        vault_id: credential.vault_id.as_str(),
        record_id: credential.service_id.as_str(),
        key_version: key_version(credential.key_version)?,
        field: credential.credential_kind.as_str(),
    })
}

fn flow_aad(service: &Service, state: &str, field: &str) -> Vec<u8> {
    EnvelopeAad {
        schema_v: 1,
        suite_id: SUITE,
        vault_id: service.vault_id.as_str(),
        record_id: state,
        key_version: 0,
        field,
    }
    .canonical_bytes()
    .into_iter()
    .chain(service.id.as_str().bytes())
    .collect()
}

fn key_version(version: i64) -> MastResult<u32> {
    u32::try_from(version).map_err(|_| MastError::Crypto("Invalid Vault Key version".into()))
}

fn expiring(tokens: &OAuth21TokenPayload, now: i64) -> bool {
    tokens
        .expires_at_ms
        .is_some_and(|expiry| expiry <= now.saturating_add(REFRESH_WINDOW_MS))
}

fn validate_tokens(tokens: &OAuth21TokenPayload) -> MastResult<()> {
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

fn bearer(credential: &Credential, token: &str) -> MastResult<UpstreamAuthHeader> {
    if token.is_empty() {
        return Err(MastError::UpstreamAuth("Empty upstream Credential".into()));
    }
    let value = SecretString::new(format!("Bearer {token}"));
    UpstreamAuthHeader::new(credential, AUTHORIZATION, value.expose_secret())
}

/// Headers MAST or the HTTP client sets, or that change how a message is framed or read. A
/// static Credential in one of these would conflict with the transport.
fn reserved_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "accept"
            | "accept-encoding"
            | "connection"
            | "content-length"
            | "content-type"
            | "cookie"
            | "host"
            | "last-event-id"
            | "mcp-protocol-version"
            | "mcp-session-id"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn require_oauth(service: &Service) -> MastResult<()> {
    if service.auth_mode != AuthMode::Oauth21 || !service.enabled {
        return Err(MastError::Forbidden("Service does not accept OAuth".into()));
    }
    Ok(())
}

fn encode_secret<T: Serialize>(value: &T) -> MastResult<SecretBytes> {
    serde_json::to_vec(value)
        .map(SecretBytes::new)
        .map_err(|_| MastError::Crypto("Could not encode OAuth Credential".into()))
}

fn decode_secret<T: DeserializeOwned>(value: SecretBytes) -> MastResult<T> {
    serde_json::from_slice(value.expose_secret())
        .map_err(|_| MastError::Crypto("Invalid stored OAuth Credential".into()))
}

pub(crate) fn service_endpoint(service: &Service) -> MastResult<Url> {
    endpoint_url(
        service
            .upstream_url
            .as_deref()
            .ok_or_else(|| MastError::Validation("Service endpoint is missing".into()))?,
    )
}

pub(crate) fn endpoint_url(raw: &str) -> MastResult<Url> {
    let url = Url::parse(raw).map_err(|_| MastError::Validation("Invalid HTTP endpoint".into()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(MastError::Validation("Invalid HTTP endpoint".into()));
    }
    Ok(url)
}

fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

fn require_secure_discovery(parent: &Url, endpoint: &Url) -> MastResult<()> {
    if endpoint.scheme() == "https"
        || (parent.scheme() == "http" && loopback(parent) && loopback(endpoint))
    {
        return Ok(());
    }
    Err(upstream("Insecure OAuth discovery endpoint"))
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

/// A policy refusal is reported as such, so that an Admin knows what to change.
pub(crate) fn send_error(error: &reqwest::Error, reason: &str) -> MastError {
    mast_egress::blocked_error(error).unwrap_or_else(|| upstream(reason))
}

async fn read_json<T: DeserializeOwned>(response: Response) -> MastResult<T> {
    if !response.status().is_success() {
        return Err(upstream("OAuth endpoint refused the request"));
    }
    let bytes = crate::sse::bounded_bytes(response).await?;
    decode_secret(SecretBytes::new(bytes))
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

pub(crate) fn upstream(reason: &str) -> MastError {
    MastError::Upstream(reason.into())
}

pub(crate) fn upstream_auth(reason: &str) -> MastError {
    MastError::UpstreamAuth(reason.into())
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
    fn clients_stored_before_the_registration_kind_were_registered_dynamically() {
        let stored = r#"{"access_token":"a","refresh_token":null,"token_type":"Bearer",
            "scope":null,"expires_at_ms":null,"dynamic_client":{"basic_auth":false,"client":{
            "client_id":"c","client_secret":null,"authorization_endpoint":"https://as.test/a",
            "token_endpoint":"https://as.test/t","issuer":null,"scopes":[]}}}"#;
        let stored: StoredTokens = serde_json::from_str(stored).unwrap();
        let client = stored.dynamic_client.unwrap();
        assert_eq!(client.registration_kind, RegistrationKind::Dcr);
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
