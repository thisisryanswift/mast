//! The OAuth connection of each Service: enrollment, and tokens that stay valid.
//!
//! Decides when and for whom MAST talks to an authorization server, and keeps what it gets.
//! [`UpstreamOAuthClient`] does the talking and [`CredentialSlots`] the keeping. Every
//! change happens under the Service's lock, so concurrent callers share one refresh.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use mast_access::credential::{CredentialGuard, CredentialSlots};
use mast_core::*;
use mast_crypto::{EnvelopeAad, VaultKeyRing, decrypt_blob, encrypt_blob, generate_session_token};
use mast_egress::EgressPolicy;
use mast_store::Store;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::client_metadata::ClientMetadataDocument;
use super::upstream::{
    EgressPolicySource, OAuth21ClientSecretPayload, OAuth21TokenPayload, RegisteredClient,
    RegistrationKind, TokenGrant, TokenRequest, UpstreamOAuthClient, validate_tokens,
};
use crate::endpoint::{
    endpoint_url, loopback, require_secure_discovery, service_egress_policy, service_endpoint,
    upstream_auth,
};
use crate::gateway::cached_tools;
use crate::scopes::{presentable_scopes, requested_scopes, split_scopes};
use crate::upstream_auth::{Generation, UpstreamAuthHeader};

const SUITE: CryptoSuiteId = CryptoSuiteId::XChaCha20Poly1305V1;
const FLOW_TTL_MS: i64 = 10 * 60 * 1000;
const REFRESH_WINDOW_MS: i64 = 60_000;
/// For a whole discovery that a User waits for, which takes up to six requests.
const SCOPE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// For the check afterwards, which may have to wait for an edit or a token refresh.
const SCOPE_RECHECK_TIMEOUT: Duration = Duration::from_secs(10);

// Keep the client of an enrollment without a static one (`dcr` or `cimd`) and its
// rotated tokens in one atomic Credential. Static client configuration stays a separate Credential.
#[derive(Deserialize, Serialize)]
struct StoredTokens {
    #[serde(flatten)]
    tokens: OAuth21TokenPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dynamic_client: Option<RegisteredClient>,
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

/// The hosts an enrollment is bound to: those the Service lists, however they are ordered or
/// spelled. Completing an enrollment is a `Conflict` once they differ from when it was started.
pub fn enrollment_allowed_hosts(service: &Service) -> Vec<String> {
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

fn default_true() -> bool {
    true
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
    /// Who started the enrollment.
    pub initiated_by: UserId,
    pub credential_id: CredentialId,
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

pub struct OAuthConnections<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<S>>,
    upstream: Arc<UpstreamOAuthClient>,
}

/// The egress policy a saved Service has now. For a caller that does not hold the Service's
/// lock, so an Admin may narrow the policy meanwhile.
struct SavedPolicy<'a, S: Store + ?Sized> {
    connections: &'a OAuthConnections<S>,
    service: &'a Service,
}

#[async_trait]
impl<S: Store + ?Sized> EgressPolicySource for SavedPolicy<'_, S> {
    /// Waits for an edit in progress and fails if the Service is gone, disabled or moved, so
    /// that no request is prepared under a policy whose replacement was already confirmed.
    async fn current(&self) -> MastResult<EgressPolicy> {
        let guard = self.connections.slots.lock(&self.service.id).await;
        let current = self.connections.reload_locked(&guard, self.service).await?;
        service_egress_policy(&current)
    }
}

/// How one enrollment presents MAST to the authorization server.
struct EnrollmentClient {
    registration: RegisteredClient,
    /// Not configured on the Service, so the Credential has to keep it.
    dynamic: bool,
    issuer_required: bool,
}

impl<S: Store + ?Sized> OAuthConnections<S> {
    /// `slots` must be the instance every other user of these Services' Credentials has.
    pub fn new(
        store: Arc<S>,
        keyring: Arc<VaultKeyRing>,
        slots: Arc<CredentialSlots<S>>,
        upstream: Arc<UpstreamOAuthClient>,
    ) -> Self {
        Self {
            store,
            keyring,
            slots,
            upstream,
        }
    }

    /// Reloads a Service whose lock the caller holds. An Admin may have narrowed its egress
    /// policy since `seen` was read. Fails if it is gone, disabled, or another endpoint.
    async fn reload_locked(&self, guard: &CredentialGuard, seen: &Service) -> MastResult<Service> {
        self.slots.require_locked(guard, &seen.id)?;
        let current = self
            .store
            .get_service_by_id(&seen.id)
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

    /// Looks up the scopes to offer for a Service. Failed discovery is reported in the result,
    /// because a static client does not need it and scopes can be entered by hand. A locked
    /// Vault or an unreadable Service configuration is an error, as it is for enrollment.
    pub async fn scope_options(&self, service: &Service) -> MastResult<ScopeOptions> {
        require_oauth(service)?;
        let client = self.read_oauth_client(service).await?;
        let resource = service_endpoint(service)?;
        // Refuse an unreadable policy instead of reporting it as failed discovery.
        service_egress_policy(service)?;
        let saved = SavedPolicy {
            connections: self,
            service,
        };
        let discovery = self.upstream.discover(resource.as_str(), &saved);
        let found = tokio::time::timeout(SCOPE_DISCOVERY_TIMEOUT, discovery).await;
        // Whatever came of it: never describe an endpoint or a client that was replaced
        // meanwhile, because enrollment would use the new one.
        tokio::time::timeout(SCOPE_RECHECK_TIMEOUT, async {
            let guard = self.slots.lock(&service.id).await;
            let current = self.reload_locked(&guard, service).await?;
            let current = self.read_oauth_client(&current).await?;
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
            Ok(Err(MastError::Forbidden(_) | MastError::EgressForbidden(_))) => {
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

    /// `scopes` are requested exactly as given. Empty leaves the choice to the static client's
    /// configuration or, without any, to the provider.
    pub async fn start_oauth_flow(
        &self,
        service: &Service,
        user_id: &UserId,
        options: OAuthFlowOptions<'_>,
    ) -> MastResult<StartedOAuthFlow> {
        require_oauth(service)?;
        let scopes = &requested_scopes(options.scopes)?;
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
        let redirect_uri = redirect_uri(&options)?;
        let guard = self.slots.lock(&service.id).await;
        let service = &self.reload_locked(&guard, service).await?;
        self.keyring.get(&service.vault_id)?;
        let resource = service_endpoint(service)?;
        let EnrollmentClient {
            registration,
            dynamic,
            issuer_required,
        } = self
            .enrollment_client(service, &resource, &redirect_uri, scopes, &options)
            .await?;
        let registration_method = registration.registration_kind;
        let include_resource = service.service_kind == ServiceKind::McpRemote;
        let pending = PendingClient {
            registration,
            dynamic,
            issuer_required,
            include_resource,
            resource: resource.to_string(),
            redirect_uri: redirect_uri.clone(),
            allowed_hosts: enrollment_allowed_hosts(service),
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
        let authorize_url = authorize_url(&pending, state, &challenge, scopes)?;
        self.store.create_oauth_flow(&flow).await?;
        Ok(StartedOAuthFlow {
            state: flow.state,
            authorize_url: authorize_url.into(),
            redirect_uri,
            callback_mode: options.callback_mode,
            registration_method,
            expires_at: flow.expires_at,
        })
    }

    /// The static client of a Service, or else one settled with its authorization server.
    /// The caller holds the Service's lock.
    async fn enrollment_client(
        &self,
        service: &Service,
        resource: &Url,
        redirect_uri: &str,
        scopes: &[String],
        options: &OAuthFlowOptions<'_>,
    ) -> MastResult<EnrollmentClient> {
        let configured = self
            .slots
            .load::<OAuth21ClientSecretPayload>(service, CredentialKind::Oauth21Client)
            .await?;
        if let Some((_, client)) = configured {
            if client.basic_auth && client.client_secret.as_deref().is_none_or(str::is_empty) {
                return Err(MastError::Validation(
                    "OAuth client_secret_basic requires a client_secret".into(),
                ));
            }
            return Ok(EnrollmentClient {
                registration: RegisteredClient::configured(client),
                dynamic: false,
                issuer_required: false,
            });
        }
        let policy = service_egress_policy(service)?;
        let metadata = self.upstream.discover(resource.as_str(), &policy).await?;
        let document = ClientMetadataDocument::new(options.public_base_url).filter(|_| {
            !options.prefer_dcr
                && matches!(options.callback_mode, OAuthCallbackMode::ServerCallback)
        });
        let registration = self
            .upstream
            .identify(&metadata, document, redirect_uri, scopes, &policy)
            .await?;
        Ok(EnrollmentClient {
            registration,
            dynamic: true,
            issuer_required: metadata.authorization_response_iss_parameter_supported,
        })
    }

    /// Finishes an enrollment. `state` works once, whatever comes of it. The tokens are stored
    /// together with the `service.oauth_connected` Audit Event.
    pub async fn complete_oauth_callback(
        &self,
        state: &str,
        code: &str,
        iss: Option<&str>,
        now_ms: i64,
    ) -> MastResult<CompletedOAuthFlow> {
        self.complete(state, code, iss, OAuthCallback::Server, now_ms)
            .await
    }

    async fn complete(
        &self,
        state: &str,
        code: &str,
        iss: Option<&str>,
        via: OAuthCallback,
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
        let guard = self.slots.lock(&flow.service_id).await;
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
            || pending.allowed_hosts != enrollment_allowed_hosts(&service)
        {
            return Err(MastError::Conflict(
                "OAuth endpoints or allowed hosts changed during enrollment; restart OAuth".into(),
            ));
        }
        if pending.dynamic {
            if self
                .slots
                .find(&service, CredentialKind::Oauth21Client)
                .await?
                .is_some()
            {
                return Err(MastError::Conflict(
                    "Static OAuth client was configured during enrollment; restart OAuth".into(),
                ));
            }
        } else {
            let (_, configured): (_, OAuth21ClientSecretPayload) = self
                .required(&service, CredentialKind::Oauth21Client)
                .await?;
            if !configured.is_same(client) {
                return Err(MastError::Conflict(
                    "OAuth client changed during enrollment; restart OAuth".into(),
                ));
            }
        }
        let request = TokenRequest {
            grant: TokenGrant::AuthorizationCode {
                code,
                redirect_uri: &flow.redirect_uri,
                verifier,
            },
            resource: &resource,
            include_resource: pending.include_resource,
        };
        let policy = service_egress_policy(&service)?;
        let tokens = self
            .upstream
            .exchange(&pending.registration, request, &policy, now_ms)
            .await?;
        let expires = tokens.expires_at_ms;
        let record = StoredTokens {
            tokens,
            dynamic_client: pending.dynamic.then_some(pending.registration),
        };
        // At once, because the code is used up: tokens that wait for a tool sync would be lost if
        // the caller went away. So this counts the tools known by now, and a sync has an Audit
        // Event of its own.
        let tools_discovered = cached_tools(&service).map_or(0, |tools| tools.len());
        let actor = &flow.initiated_by_user;
        let connected = |credential: &Credential| {
            AuditRecord::ServiceOAuthConnected {
                actor,
                service: &service,
                credential: &credential.id,
                tools_discovered,
                via,
            }
            .at(now_ms)
        };
        let credential = self
            .slots
            .store_with_audit(
                &guard,
                &service,
                CredentialKind::Oauth21Tokens,
                &record,
                expires,
                now_ms,
                actor,
                &connected,
            )
            .await?;
        Ok(CompletedOAuthFlow {
            credential_id: credential.id,
            service,
            initiated_by: flow.initiated_by_user,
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
        let via = OAuthCallback::PasteRedirect;
        self.complete(expected_state, code, get("iss"), via, now_ms)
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

    /// [`Self::get_valid_access_token`] as the header for an MCP upstream.
    pub async fn auth_header(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<UpstreamAuthHeader> {
        require_oauth(service)?;
        self.keyring.get(&service.vault_id)?;
        let resource = service_endpoint(service)?;
        require_secure_discovery(&resource, &resource)?;
        let (credential, record) = self.tokens(service).await?;
        if expiring(&record.tokens, now_ms) {
            let observed = Generation::of(&credential);
            drop(record);
            return self.refresh(service, now_ms, observed, false).await;
        }
        UpstreamAuthHeader::bearer(&credential, &record.tokens.access_token)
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
        drop(record);
        self.refresh(service, now_ms, Generation::of(&credential), false)
            .await?;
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
        let rejected = record.tokens.access_token == rejected_token;
        drop(record);
        if rejected {
            self.refresh(service, now_ms, Generation::of(&credential), true)
                .await?;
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
        self.refresh(service, now_ms, generation, true).await
    }

    /// Fails unless `auth` still is the Service's stored OAuth token. Replacing the OAuth
    /// client deletes the token without changing the Service row.
    pub(crate) async fn require_current_token(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<()> {
        self.slots.require_locked(guard, &service.id)?;
        let stored = self
            .slots
            .find(service, CredentialKind::Oauth21Tokens)
            .await?
            .ok_or_else(|| upstream_auth("Missing upstream Credential"))?;
        if !auth.is_from(&stored) {
            return Err(MastError::Conflict(
                "Upstream Credential changed; retry".into(),
            ));
        }
        Ok(())
    }

    /// Replaces the tokens unless another caller already did since `observed`. If the upstream
    /// rejected them, `forced` replaces them before they expire.
    async fn refresh(
        &self,
        service: &Service,
        now_ms: i64,
        observed: Generation,
        forced: bool,
    ) -> MastResult<UpstreamAuthHeader> {
        let guard = self.slots.lock(&service.id).await;
        let service = &self.reload_locked(&guard, service).await?;
        let (credential, record) = self.tokens(service).await?;
        let StoredTokens {
            tokens,
            dynamic_client,
        } = record;
        let current = UpstreamAuthHeader::bearer(&credential, &tokens.access_token)?;
        let expires = tokens.expires_at_ms;
        let expired = expires.is_some_and(|expiry| expiry <= now_ms);
        let replaced = current.generation != Some(observed);
        if !expired && (replaced || (!forced && !expiring(&tokens, now_ms))) {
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
            let (_, configured) = self
                .required(service, CredentialKind::Oauth21Client)
                .await?;
            static_client = RegisteredClient::configured(configured);
            &static_client
        };
        let resource = service_endpoint(service)?;
        let request = TokenRequest {
            grant: TokenGrant::RefreshToken(refresh_token),
            resource: &resource,
            include_resource: service.service_kind == ServiceKind::McpRemote,
        };
        let policy = service_egress_policy(service)?;
        let mut replacement = self
            .upstream
            .exchange(client, request, &policy, now_ms)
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
            .slots
            .store(
                &guard,
                service,
                CredentialKind::Oauth21Tokens,
                &record,
                expires,
                now_ms,
            )
            .await?;
        UpstreamAuthHeader::bearer(&credential, &record.tokens.access_token)
    }

    async fn tokens(&self, service: &Service) -> MastResult<(Credential, StoredTokens)> {
        let (credential, record): (_, StoredTokens) = self
            .required(service, CredentialKind::Oauth21Tokens)
            .await?;
        validate_tokens(&record.tokens)?;
        if credential.expires_at != record.tokens.expires_at_ms {
            return Err(MastError::Crypto("OAuth Credential expiry mismatch".into()));
        }
        Ok((credential, record))
    }

    async fn required<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<(Credential, T)> {
        self.slots
            .load(service, kind)
            .await?
            .ok_or_else(|| upstream_auth("Missing upstream Credential"))
    }

    async fn vault(&self, service: &Service) -> MastResult<Vault> {
        self.store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault".into()))
    }

    /// Reads the decrypted static `Oauth21Client` payload if the Vault is unlocked and a
    /// static client is configured. Does not extend the Vault's idle auto-lock timer.
    /// Never expose `client_secret` in DTOs or logs.
    pub async fn read_oauth_client(
        &self,
        service: &Service,
    ) -> MastResult<Option<OAuth21ClientSecretPayload>> {
        Ok(self
            .slots
            .peek::<OAuth21ClientSecretPayload>(service, CredentialKind::Oauth21Client)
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
            .slots
            .peek::<StoredTokens>(service, CredentialKind::Oauth21Tokens)
            .await?
            .map(|(_, record)| {
                record.tokens.refresh_token.is_some()
                    && (record.dynamic_client.is_some() || has_static_client)
            }))
    }
}

/// Where the authorization server sends the User back to.
fn redirect_uri(options: &OAuthFlowOptions<'_>) -> MastResult<String> {
    Ok(match options.callback_mode {
        OAuthCallbackMode::ServerCallback => {
            let base = endpoint_url(options.public_base_url)?;
            if base.scheme() != "https" || base.query().is_some() {
                return Err(MastError::Validation(
                    "Invalid HTTPS callback base URL".into(),
                ));
            }
            format!("{}/oauth/callback", base.as_str().trim_end_matches('/'))
        }
        OAuthCallbackMode::PasteRedirect => {
            let url = endpoint_url(
                options
                    .custom_redirect_uri
                    .unwrap_or("http://127.0.0.1:0/callback"),
            )?;
            // The User's own browser resolves this name, and MAST never connects to it. So it is
            // as good as a loopback address here, unlike in `require_secure_discovery`.
            let localhost = matches!(
                url.host(),
                Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case("localhost")
            );
            if url.query().is_some() || (url.scheme() != "https" && !loopback(&url) && !localhost) {
                return Err(MastError::Validation("Invalid paste redirect URI".into()));
            }
            url.into()
        }
    })
}

fn authorize_url(
    pending: &PendingClient,
    state: &str,
    challenge: &str,
    scopes: &[String],
) -> MastResult<Url> {
    let client = &pending.registration.client;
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
            .append_pair("redirect_uri", &pending.redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        if pending.include_resource {
            pairs.append_pair("resource", &pending.resource);
        }
        if !scopes.is_empty() {
            pairs.append_pair("scope", &scopes.join(" "));
        }
    }
    Ok(authorize)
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

fn require_oauth(service: &Service) -> MastResult<()> {
    if !service.enabled {
        return Err(MastError::ServiceDisabled("Service is disabled".into()));
    }
    if service.auth_mode != AuthMode::Oauth21 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_redirect_goes_to_https_or_to_the_users_own_machine() {
        let redirect = |callback_mode, uri: &str| {
            redirect_uri(&OAuthFlowOptions {
                callback_mode,
                public_base_url: uri,
                custom_redirect_uri: Some(uri),
                scopes: &[],
                prefer_dcr: false,
            })
        };
        for uri in [
            "http://localhost:8443/oauth/callback",
            "http://localhost/oauth/callback",
            "http://127.0.0.1:8443/oauth/callback",
            "http://[::1]:8443/oauth/callback",
            "https://mast.example.com/oauth/callback",
        ] {
            let accepted = redirect(OAuthCallbackMode::PasteRedirect, uri);
            assert_eq!(accepted.unwrap(), uri);
        }
        for uri in [
            "http://example.com/callback",
            "http://localhost.example.com/callback",
            "http://notlocalhost/callback",
            "http://localhost:8443/callback?next=x",
        ] {
            let refused = redirect(OAuthCallbackMode::PasteRedirect, uri);
            assert!(matches!(refused, Err(MastError::Validation(_))), "{uri}");
        }
        // The server callback still needs HTTPS, and so does discovery.
        let server = redirect(OAuthCallbackMode::ServerCallback, "http://localhost:8443");
        assert!(matches!(server, Err(MastError::Validation(_))));
        let localhost = Url::parse("http://localhost:8443/").unwrap();
        assert!(require_secure_discovery(&localhost, &localhost).is_err());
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
}
