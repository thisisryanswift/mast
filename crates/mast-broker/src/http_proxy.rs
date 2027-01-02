use std::{net::IpAddr, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use mast_access::credential::{CredentialGuard, CredentialSlots};
use mast_core::{audit::ProxiedRequest, *};
use mast_crypto::{VaultKeyRing, install_pq_crypto_provider};
use mast_store::Store;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::{Host, Url};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    access::{Access, audited, load_context, require_allow},
    credentials,
    generic_secret::GenericLoginPayload,
    ssrf::{EgressPolicy, canonicalize_request_path, validate_outbound_url},
};

// These caller-supplied headers can override the origin, method, or path
// that some upstream routers evaluate. Only forward the brokered values.
const ROUTING_OVERRIDE_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-forwarded-prefix",
    "x-http-method",
    "x-http-method-override",
    "x-mast-approval-proof",
    "x-method-override",
    "x-original-uri",
    "x-original-url",
    "x-rewrite-url",
];

pub(crate) const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;
/// Default idle-read timeout for proxied upstream HTTP requests and streams.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Boxed streaming body returned by the HTTP proxy (both reverse proxy and MITM).
pub type ProxyBody = BoxBody<Bytes, std::io::Error>;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpServiceConfig {
    pub allowed_hosts: Vec<String>,
    pub path_prefix: Option<String>,
    pub inject_header: Option<String>,
    pub inject_prefix: Option<String>,
    pub inject_suffix: Option<String>,
    pub cookie_name: Option<String>,
    pub placeholder: Option<String>,
    pub allow_cidrs: Vec<String>,
    pub allow_loopback: bool,
    pub allow_break_glass_checkout: bool,
    pub allow_set_cookie: bool,
    /// Server-managed non-secret digest of the static OAuth client so `service_revision` covers it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth_client_fingerprint: Option<String>,
}

impl HttpServiceConfig {
    pub fn from_service(service: &Service) -> MastResult<Self> {
        let mut config: Self = serde_json::from_str(&service.config_json)
            .map_err(|_| MastError::Validation("invalid HTTP Service config".into()))?;
        if config.allowed_hosts.is_empty() {
            config.allowed_hosts.push(
                service_url(service)?
                    .host_str()
                    .ok_or_else(invalid_upstream)?
                    .to_owned(),
            );
        } else {
            for pattern in &config.allowed_hosts {
                if !is_valid_allowed_host_pattern(pattern) {
                    return Err(MastError::Validation(
                        "invalid allowed_hosts pattern".into(),
                    ));
                }
            }
        }
        if config
            .placeholder
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 256)
        {
            return Err(MastError::Validation(
                "invalid HTTP Credential placeholder".into(),
            ));
        }
        if let Some(prefix) = config.path_prefix.as_mut() {
            let literal = prefix.strip_suffix('*').unwrap_or(prefix);
            let normalized = if literal.is_empty() && prefix.ends_with('*') {
                String::new()
            } else if literal.starts_with('/') {
                canonicalize_request_path(literal)?
            } else {
                canonicalize_request_path(&format!("/{literal}"))?
            };
            *prefix = if prefix.ends_with('*') {
                format!("{normalized}*")
            } else {
                normalized
            };
        }
        Ok(config)
    }

    pub fn matches_host(&self, host: &str) -> bool {
        self.host_match_specificity(host).is_some()
    }

    /// Returns host match specificity for proxy routing: `Some(2)` for an exact
    /// host match, `Some(1)` for a wildcard (`*.domain`) match, or `None`.
    pub fn host_match_specificity(&self, host: &str) -> Option<u8> {
        let host = normalize_host_str(host);
        if host.is_empty() {
            return None;
        }
        let is_ip = host.parse::<IpAddr>().is_ok();
        let mut best: Option<u8> = None;
        for pattern in &self.allowed_hosts {
            let pattern = normalize_host_str(pattern);
            match pattern.strip_prefix("*.") {
                Some(suffix) if !suffix.is_empty() && !is_ip => {
                    if host
                        .strip_suffix(suffix)
                        .is_some_and(|label| label.len() > 1 && label.ends_with('.'))
                    {
                        best = Some(best.map_or(1, |prev| prev.max(1)));
                    }
                }
                Some(_) => {}
                None if host == pattern => return Some(2),
                None => {}
            }
        }
        best
    }

    /// Returns true when `upstream_url`'s host belongs to (or is the apex of)
    /// `allowed_hosts`, meaning a matched `connect_host` (e.g. a `*.domain` subdomain
    /// or secondary host in `allowed_hosts`) should be forwarded to directly rather than
    /// routed to a separate alias origin.
    pub(crate) fn forwards_to_connect_host(&self, configured_host: &str) -> bool {
        let configured = normalize_host_str(configured_host);
        if configured.is_empty() {
            return false;
        }
        self.matches_host(&configured)
            || self.allowed_hosts.iter().any(|pattern| {
                normalize_host_str(pattern)
                    .strip_prefix("*.")
                    .is_some_and(|suffix| suffix == configured)
            })
    }

    pub(crate) fn path_match_length(&self, path: &str) -> Option<usize> {
        let Some(prefix) = self.path_prefix.as_deref() else {
            return Some(0);
        };
        if let Some(literal) = prefix.strip_suffix('*') {
            return path.starts_with(literal).then_some(literal.len());
        }
        if prefix == "/" {
            return Some(1);
        }
        let prefix = prefix.trim_end_matches('/');
        path.strip_prefix(prefix)
            .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
            .map(|_| prefix.len())
    }

    /// Whether `service` has a Credential. All that are not for HTTP alone do.
    fn uses_credential(&self, service: &Service) -> bool {
        service.auth_mode != AuthMode::None
            || service.service_kind != ServiceKind::HttpUpstream
            || self.inject_header.is_some()
            || self.cookie_name.is_some()
            || self.placeholder.is_some()
    }

    fn egress_policy(&self) -> MastResult<EgressPolicy> {
        EgressPolicy::parse(&self.allow_cidrs, self.allow_loopback)
    }
}

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct StaticSecretPayload {
    pub header_name: Option<String>,
    pub value: String,
    #[serde(default)]
    pub cookie_value: Option<String>,
}

/// The caller authenticates the Agent before invoking the broker.
pub struct BrokerHttpRequest {
    pub agent_id: AgentId,
    pub agent_token: Option<AgentTokenAttribution>,
    pub service_id: ServiceId,
    pub method: Method,
    /// Raw request path before URL normalization, without the query string.
    pub raw_path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub now_ms: i64,
}

pub struct BrokerHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

pub struct BrokerHttpStreamResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ProxyBody,
}

#[async_trait::async_trait]
pub trait HttpOAuthTokenProvider: Send + Sync {
    async fn bearer_token_for_service(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<(CredentialId, Zeroizing<String>)>;
}

pub struct HttpBroker<S> {
    pub(crate) store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<S>>,
    oauth_provider: Option<Arc<dyn HttpOAuthTokenProvider>>,
    upstream_timeout: Duration,
}

impl<S: Store> HttpBroker<S> {
    /// `slots` must be the instance every other user of these Services' Credentials has.
    pub fn new(store: Arc<S>, keyring: Arc<VaultKeyRing>, slots: Arc<CredentialSlots<S>>) -> Self {
        Self {
            store,
            keyring,
            slots,
            oauth_provider: None,
            upstream_timeout: DEFAULT_PROXY_TIMEOUT,
        }
    }

    pub fn with_oauth_provider(mut self, provider: Arc<dyn HttpOAuthTokenProvider>) -> Self {
        self.oauth_provider = Some(provider);
        self
    }

    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_timeout = timeout;
        self
    }

    pub fn upstream_timeout(&self) -> Duration {
        self.upstream_timeout
    }

    pub async fn store_static_secret(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        payload: &StaticSecretPayload,
        now_ms: i64,
    ) -> MastResult<CredentialId> {
        if payload.value.is_empty() {
            return Err(MastError::Validation("empty static Credential".into()));
        }
        let kind = CredentialKind::StaticSecret;
        let stored = self
            .slots
            .store(guard, service, kind, payload, None, now_ms)
            .await?;
        Ok(stored.id)
    }

    pub async fn broker_http_request(
        &self,
        req: BrokerHttpRequest,
    ) -> MastResult<BrokerHttpResponse> {
        self.broker_request(req, None).await
    }

    pub async fn broker_http_stream(
        &self,
        req: BrokerHttpRequest,
    ) -> MastResult<BrokerHttpStreamResponse> {
        self.broker_request_stream(req, None).await
    }

    pub(crate) async fn broker_request(
        &self,
        req: BrokerHttpRequest,
        connect_host: Option<&str>,
    ) -> MastResult<BrokerHttpResponse> {
        let prepared = self.prepare_and_audit(req, connect_host).await?;
        prepared.send().await
    }

    pub(crate) async fn broker_request_stream(
        &self,
        req: BrokerHttpRequest,
        connect_host: Option<&str>,
    ) -> MastResult<BrokerHttpStreamResponse> {
        let prepared = self.prepare_and_audit(req, connect_host).await?;
        prepared.send_stream().await
    }

    async fn prepare_and_audit(
        &self,
        req: BrokerHttpRequest,
        connect_host: Option<&str>,
    ) -> MastResult<PreparedRequest> {
        let (agent, vault, service) =
            load_context(&*self.store, &req.agent_id, &req.service_id).await?;
        let agent_token = req.agent_token.clone();
        let access = Access {
            agent: &agent,
            token: agent_token.as_ref(),
            vault: &vault,
            service: &service,
            now_ms: req.now_ms,
        };
        let mut credential_id = None;
        let mut request = proxied_request(&service, &req.method, &req.raw_path);
        let prepared = self
            .prepare(&access, req, connect_host, &mut credential_id, &mut request)
            .await;
        // Record the authorization before an upstream side effect. Query, headers, and body can
        // all contain downstream Credential material, so only the method and scrubbed path are.
        self.store
            .append_audit_event(
                AuditRecord::HttpProxyCalled {
                    target: access.target(),
                    request: &request,
                    credential: credential_id.as_ref(),
                    outcome: audited(&prepared).map(|_| ()),
                }
                .at(access.now_ms),
            )
            .await?;
        prepared
    }

    async fn prepare(
        &self,
        access: &Access<'_>,
        mut req: BrokerHttpRequest,
        connect_host: Option<&str>,
        credential_id: &mut Option<CredentialId>,
        audited_request: &mut ProxiedRequest,
    ) -> MastResult<PreparedRequest> {
        let service = access.service;
        let grant = access.grant(&*self.store, None).await?;
        if !matches!(
            service.service_kind,
            ServiceKind::HttpUpstream | ServiceKind::GenericSecret
        ) || (connect_host.is_some() && service.service_kind != ServiceKind::HttpUpstream)
            || matches!(req.method, Method::CONNECT | Method::TRACE)
        {
            return Err(MastError::Forbidden(
                "HTTP proxy capability unavailable".into(),
            ));
        }
        let path = canonicalize_request_path(&req.raw_path)?;
        let config = HttpServiceConfig::from_service(service)?;
        if connect_host.is_some_and(|host| {
            !config.matches_host(host) || config.path_match_length(&path).is_none()
        }) {
            return Err(MastError::Forbidden("CONNECT host is unavailable".into()));
        }
        let mut url = service_url(service)?;
        if let Some(host) = connect_host {
            let target_host = normalize_connect_host(host)?;
            let configured_host = url.host_str().map(normalize_host_str);
            if configured_host.as_deref().is_some_and(|cfg_host| {
                cfg_host != target_host.as_str() && config.forwards_to_connect_host(cfg_host)
            }) {
                // Matched via wildcard or multi-host allowed_hosts: forward to the
                // matched host while preserving the Service's configured scheme/port.
                let url_host = if target_host.contains(':') {
                    format!("[{target_host}]")
                } else {
                    target_host
                };
                url.set_host(Some(&url_host))
                    .map_err(|_| invalid_upstream())?;
            }
        }
        let base_path = canonicalize_request_path(url.path())?;
        let mut upstream_path =
            Zeroizing::new(format!("{}{path}", base_path.trim_end_matches('/')));
        let args = json!({});
        require_allow(
            access
                .policy(
                    &*self.store,
                    &grant,
                    &format!("{} {path}", req.method),
                    &args,
                )
                .await?,
        )?;
        if req.body.len() > MAX_HTTP_BODY {
            return Err(MastError::Validation("HTTP request body too large".into()));
        }
        let client = pinned_client(&url, &config, self.upstream_timeout).await?;

        strip_hop_headers(&mut req.headers);
        req.headers.remove(header::HOST);
        req.headers.remove(header::CONTENT_LENGTH);
        for name in ROUTING_OVERRIDE_HEADERS {
            req.headers.remove(*name);
        }
        let authorization = req.headers.remove(header::AUTHORIZATION);
        self.keyring.get(&service.vault_id)?;
        let mut secrets = Vec::new();
        let mut body = req.body;
        let mut query = req.query.take().map(Zeroizing::new);
        if config.uses_credential(service) {
            let HttpCredential {
                value,
                default_header,
                default_prefix,
                additional_sensitive,
                cookie_value,
            } = self
                .load_credential(service, req.now_ms, credential_id)
                .await?;
            // An Agent that got hold of the Credential may have put it in the path itself, which
            // can be told only now.
            *audited_request = scrubbed_request(&config, &req.method, &path);
            for secret in [
                Some(&value),
                additional_sensitive.as_ref(),
                cookie_value.as_ref(),
            ] {
                audited_request.redact(secret.map_or("", |secret| secret.as_str()));
            }
            audited_request.redact_authority(&req.raw_path);
            if let Some(secret) = additional_sensitive {
                secrets.push(secret);
            }
            if value.is_empty() {
                return Err(invalid_injection());
            }
            let mut injected = false;
            if let Some(placeholder) = config.placeholder.as_deref() {
                if let Some(auth) = authorization.as_ref().and_then(|value| value.to_str().ok()) {
                    for prefix in ["", "Bearer ", "Basic "] {
                        if auth.strip_prefix(prefix) == Some(placeholder) {
                            let replacement = Zeroizing::new(format!("{prefix}{}", value.as_str()));
                            req.headers
                                .insert(header::AUTHORIZATION, sensitive_header(&replacement)?);
                            injected = true;
                            break;
                        }
                    }
                }
                injected |= substitute_headers(&mut req.headers, placeholder, &value)?;
                if let Some(query) = query.as_mut() {
                    let encoded = Zeroizing::new(
                        url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>(),
                    );
                    if query.contains(placeholder) {
                        *query = Zeroizing::new(replace_bounded(
                            query,
                            placeholder,
                            &encoded,
                            32 * 1024,
                        )?);
                        secrets.push(encoded);
                        injected = true;
                    }
                }
                if upstream_path.contains(placeholder) {
                    if !is_safe_path_secret(&value) {
                        return Err(invalid_injection());
                    }
                    let substituted = Zeroizing::new(replace_bounded(
                        &upstream_path,
                        placeholder,
                        &value,
                        8 * 1024,
                    )?);
                    if substituted
                        .split('/')
                        .any(|segment| segment == "." || segment == "..")
                    {
                        return Err(invalid_injection());
                    }
                    upstream_path = substituted;
                    injected = true;
                }
                if let Some(replaced) = substitute_body(&body, placeholder, &value)? {
                    body = replaced;
                    injected = true;
                }
            }
            let default_header = default_header
                .as_ref()
                .filter(|_| service.auth_mode != AuthMode::Oauth21 || !injected);
            if let Some(name) = config.inject_header.as_ref().or(default_header) {
                let name =
                    HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid_injection())?;
                if forbidden_injection_header(&name) {
                    return Err(invalid_injection());
                }
                let full_value = Zeroizing::new(format!(
                    "{}{}{}",
                    config.inject_prefix.as_deref().unwrap_or(default_prefix),
                    value.as_str(),
                    config.inject_suffix.as_deref().unwrap_or("")
                ));
                req.headers.insert(name, sensitive_header(&full_value)?);
                injected = true;
            }
            if let Some(name) = &config.cookie_name {
                inject_cookie(
                    &mut req.headers,
                    name,
                    cookie_value.as_deref().unwrap_or(&value),
                )?;
                injected = true;
            }
            if !injected {
                return Err(invalid_injection());
            }
            secrets.extend(cookie_value);
            secrets.push(value);
        }
        url.set_path(&upstream_path);
        // Combine the Service's configured query with the caller's query.
        if let Some(query) = query.as_deref() {
            let query = match url.query() {
                Some(configured) if !configured.is_empty() => {
                    Zeroizing::new(format!("{configured}&{query}"))
                }
                _ => Zeroizing::new(query.to_owned()),
            };
            url.set_query(Some(&query));
        }
        req.headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        Ok(PreparedRequest {
            request: client
                .request(req.method, url)
                .headers(req.headers)
                .body(body),
            allow_set_cookie: config.allow_set_cookie,
            secrets,
        })
    }
    async fn load_credential(
        &self,
        service: &Service,
        now_ms: i64,
        credential_id: &mut Option<CredentialId>,
    ) -> MastResult<HttpCredential> {
        if service.auth_mode == AuthMode::Oauth21
            && service.service_kind == ServiceKind::HttpUpstream
        {
            let provider = self.oauth_provider.as_ref().ok_or_else(|| {
                MastError::Forbidden("HTTP OAuth token provider unavailable".into())
            })?;
            let (id, value) = provider.bearer_token_for_service(service, now_ms).await?;
            *credential_id = Some(id);
            return Ok(HttpCredential {
                value,
                default_header: Some("authorization".into()),
                default_prefix: "Bearer ",
                additional_sensitive: None,
                cookie_value: None,
            });
        }
        let mut additional_sensitive = None;
        let mut cookie_value = None;
        let kind = match service.auth_mode {
            AuthMode::StaticBearer | AuthMode::StaticHeader => CredentialKind::StaticSecret,
            AuthMode::HttpBasic => CredentialKind::GenericLogin,
            AuthMode::None if service.service_kind == ServiceKind::GenericSecret => {
                CredentialKind::GenericLogin
            }
            AuthMode::None => CredentialKind::StaticSecret,
            _ => {
                return Err(MastError::Forbidden(
                    "unsupported HTTP Credential mode".into(),
                ));
            }
        };
        let row = credentials::find(&self.slots, service, kind).await?;
        *credential_id = Some(row.id.clone());
        let (value, default_header, default_prefix) = match kind {
            CredentialKind::GenericLogin => {
                let login: GenericLoginPayload = credentials::read(&self.slots, &row, now_ms)?;
                if login.password.is_empty()
                    || (service.auth_mode == AuthMode::HttpBasic && login.username.contains(':'))
                {
                    return Err(invalid_injection());
                }
                if service.auth_mode == AuthMode::HttpBasic {
                    let material = Zeroizing::new(format!("{}:{}", login.username, login.password));
                    additional_sensitive = Some(Zeroizing::new(login.password.clone()));
                    (
                        Zeroizing::new(STANDARD.encode(material.as_bytes())),
                        Some("authorization".to_owned()),
                        "Basic ",
                    )
                } else {
                    (Zeroizing::new(login.password.clone()), None, "")
                }
            }
            _ => {
                let mut secret: StaticSecretPayload = credentials::read(&self.slots, &row, now_ms)?;
                cookie_value = secret.cookie_value.take().map(Zeroizing::new);
                if service.auth_mode == AuthMode::StaticBearer {
                    (
                        Zeroizing::new(std::mem::take(&mut secret.value)),
                        Some("authorization".to_owned()),
                        "Bearer ",
                    )
                } else {
                    (
                        Zeroizing::new(std::mem::take(&mut secret.value)),
                        secret.header_name.take(),
                        "",
                    )
                }
            }
        };
        Ok(HttpCredential {
            value,
            default_header,
            default_prefix,
            additional_sensitive,
            cookie_value,
        })
    }
}

struct HttpCredential {
    value: Zeroizing<String>,
    default_header: Option<String>,
    default_prefix: &'static str,
    additional_sensitive: Option<Zeroizing<String>>,
    cookie_value: Option<Zeroizing<String>>,
}

async fn pinned_client(
    url: &Url,
    config: &HttpServiceConfig,
    upstream_timeout: Duration,
) -> MastResult<reqwest::Client> {
    outbound_client(url, &config.egress_policy()?, upstream_timeout).await
}

async fn outbound_client(
    url: &Url,
    policy: &EgressPolicy,
    upstream_timeout: Duration,
) -> MastResult<reqwest::Client> {
    let addresses = validate_outbound_url(url, policy).await?;
    install_pq_crypto_provider()?;
    let mut client = reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .read_timeout(upstream_timeout);
    if let Some(Host::Domain(host)) = url.host() {
        client = client.resolve_to_addrs(host, &addresses);
    }
    client.build().map_err(upstream_error)
}

pub(crate) async fn prepare_passthrough_http(
    url: Url,
    method: Method,
    mut headers: HeaderMap,
    body: Bytes,
    policy: &EgressPolicy,
    upstream_timeout: Duration,
) -> MastResult<PreparedRequest> {
    let client = outbound_client(&url, policy, upstream_timeout).await?;
    strip_hop_headers(&mut headers);
    headers.remove(header::HOST);
    headers.remove(header::AUTHORIZATION);
    headers.remove(header::CONTENT_LENGTH);
    for name in ROUTING_OVERRIDE_HEADERS {
        headers.remove(*name);
    }
    Ok(PreparedRequest {
        request: client.request(method, url).headers(headers).body(body),
        allow_set_cookie: true,
        secrets: Vec::new(),
    })
}

pub(crate) struct PreparedRequest {
    request: reqwest::RequestBuilder,
    allow_set_cookie: bool,
    secrets: Vec<Zeroizing<String>>,
}

impl PreparedRequest {
    async fn send_headers(
        self,
    ) -> MastResult<(
        reqwest::Response,
        StatusCode,
        HeaderMap,
        Vec<Zeroizing<String>>,
    )> {
        let mut response = self.request.send().await.map_err(upstream_error)?;
        let status = response.status();
        let mut headers = std::mem::take(response.headers_mut());
        strip_hop_headers(&mut headers);
        headers.remove(header::CONTENT_LENGTH);
        if !self.allow_set_cookie {
            headers.remove(header::SET_COOKIE);
        }
        let secrets: Vec<Zeroizing<String>> = self
            .secrets
            .into_iter()
            .filter(|secret| !secret.is_empty())
            .collect();
        if !secrets.is_empty()
            && headers
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .any(|value| {
                    value
                        .to_str()
                        .map_or(true, |value| !value.eq_ignore_ascii_case("identity"))
                })
        {
            return Err(MastError::Upstream(
                "upstream ignored identity response encoding".into(),
            ));
        }
        // Upstream errors and debug endpoints can echo injected values in headers.
        if secrets.iter().any(|secret| {
            let secret = secret.as_bytes();
            headers
                .values()
                .any(|header| contains(header.as_bytes(), secret))
        }) {
            return Err(MastError::Upstream(
                "upstream response contains Credential material".into(),
            ));
        }
        Ok((response, status, headers, secrets))
    }

    pub(crate) async fn send(self) -> MastResult<BrokerHttpResponse> {
        let (mut response, status, headers, secrets) = self.send_headers().await?;
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(upstream_error)? {
            if body.len() + chunk.len() > MAX_HTTP_BODY {
                return Err(MastError::Upstream("HTTP response body too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        if secrets
            .iter()
            .any(|secret| contains(&body, secret.as_bytes()))
        {
            return Err(MastError::Upstream(
                "upstream response contains Credential material".into(),
            ));
        }
        Ok(BrokerHttpResponse {
            status,
            headers,
            body: Bytes::from_owner(body),
        })
    }

    pub(crate) async fn send_stream(self) -> MastResult<BrokerHttpStreamResponse> {
        let (response, status, headers, secrets) = self.send_headers().await?;
        let body = streaming_body(response, secrets);
        Ok(BrokerHttpStreamResponse {
            status,
            headers,
            body,
        })
    }
}

struct StreamingRedactor {
    response: Option<reqwest::Response>,
    secrets: Vec<Zeroizing<String>>,
    pending: Zeroizing<Vec<u8>>,
}

/// Streams upstream chunks immediately while withholding only the longest suffix
/// that is a proper prefix of any injected secret. If a complete secret ever
/// appears (including split across chunk boundaries), the stream aborts with an
/// I/O error before emitting any byte of that secret.
fn streaming_body(response: reqwest::Response, secrets: Vec<Zeroizing<String>>) -> ProxyBody {
    let state = StreamingRedactor {
        response: Some(response),
        secrets,
        pending: Zeroizing::new(Vec::new()),
    };
    let stream = futures::stream::unfold(state, |mut state| async move {
        loop {
            let response = state.response.as_mut()?;
            match response.chunk().await {
                Err(_) => {
                    state.pending.clear();
                    state.response = None;
                    return Some((
                        Err(std::io::Error::other("HTTP upstream stream failed")),
                        state,
                    ));
                }
                Ok(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if state.secrets.is_empty() {
                        return Some((Ok(Frame::data(chunk)), state));
                    }
                    state.pending.extend_from_slice(&chunk);
                    if state
                        .secrets
                        .iter()
                        .any(|secret| contains(&state.pending, secret.as_bytes()))
                    {
                        state.pending.clear();
                        state.response = None;
                        return Some((
                            Err(std::io::Error::other(
                                "upstream response contains Credential material",
                            )),
                            state,
                        ));
                    }
                    let overlap = max_prefix_overlap(&state.pending, &state.secrets);
                    let flush_len = state.pending.len().saturating_sub(overlap);
                    if flush_len > 0 {
                        let out = Bytes::copy_from_slice(&state.pending[..flush_len]);
                        state.pending.drain(..flush_len);
                        return Some((Ok(Frame::data(out)), state));
                    }
                }
                Ok(None) => {
                    state.response = None;
                    if !state.pending.is_empty() {
                        let out = Bytes::copy_from_slice(&state.pending);
                        state.pending.clear();
                        return Some((Ok(Frame::data(out)), state));
                    }
                    return None;
                }
            }
        }
    });
    StreamBody::new(stream).boxed()
}

fn max_prefix_overlap(pending: &[u8], secrets: &[Zeroizing<String>]) -> usize {
    let mut overlap = 0;
    for secret in secrets {
        let needle = secret.as_bytes();
        let max_check = pending.len().min(needle.len().saturating_sub(1));
        for len in (overlap + 1..=max_check).rev() {
            if pending.ends_with(&needle[..len]) {
                overlap = len;
                break;
            }
        }
    }
    overlap
}

fn normalize_host_str(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn normalize_connect_host(host: &str) -> MastResult<String> {
    let normalized = normalize_host_str(host);
    if normalized.is_empty() || normalized.len() > 253 {
        return Err(MastError::Forbidden("CONNECT host is unavailable".into()));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    match ServerName::try_from(normalized.as_str()) {
        Ok(ServerName::DnsName(_)) => Ok(normalized),
        _ => Err(MastError::Forbidden("CONNECT host is unavailable".into())),
    }
}

/// Validates an `allowed_hosts` entry: exact DNS name, IP literal, or wildcard
/// `*.<at-least-two-DNS-labels>` (rejects `*`, `*.com`, schemes, ports, paths).
pub fn is_valid_allowed_host_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let normalized = normalize_host_str(trimmed);
    if normalized.is_empty() {
        return false;
    }
    if let Some(suffix) = normalized.strip_prefix("*.") {
        if suffix.contains('*') || !suffix.contains('.') || suffix.parse::<IpAddr>().is_ok() {
            return false;
        }
        return is_valid_dns_name(suffix);
    }
    if normalized.contains('*') {
        return false;
    }
    if normalized.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_valid_dns_name(&normalized)
}

fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let valid_labels = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    valid_labels && matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_)))
}

/// Single-segment RFC 3986 `pchar` excluding `%`, `/`, `?`, `#`, whitespace, and control
/// characters, so path substitution cannot inject segments, query params, or traversal.
fn is_safe_path_secret(secret: &str) -> bool {
    !secret.is_empty()
        && secret != "."
        && secret != ".."
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b))
}

/// What Audit Events say about a request for `service` unless its Credential gets loaded. If it
/// has one, the path is withheld, as nobody can tell whether the Credential is in there.
pub(crate) fn proxied_request(
    service: &Service,
    method: &Method,
    raw_path: &str,
) -> ProxiedRequest {
    let canonical = canonicalize_request_path(raw_path);
    let path = canonical.as_deref().unwrap_or(raw_path);
    let mut request = ProxiedRequest::new(method.as_str(), path);
    request.redact_authority(raw_path);
    if !serde_json::from_str::<HttpServiceConfig>(&service.config_json)
        .is_ok_and(|config| !config.uses_credential(service))
    {
        request.withhold_path();
    }
    request
}

/// The caller must also redact the Credential, and then the authority, which is no longer
/// recognizable in the canonical `path`.
fn scrubbed_request(config: &HttpServiceConfig, method: &Method, path: &str) -> ProxiedRequest {
    let mut request = ProxiedRequest::new(method.as_str(), path);
    request.redact(config.placeholder.as_deref().unwrap_or_default());
    request
}

fn service_url(service: &Service) -> MastResult<Url> {
    Url::parse(
        service
            .upstream_url
            .as_deref()
            .ok_or_else(invalid_upstream)?,
    )
    .map_err(|_| invalid_upstream())
}

fn invalid_upstream() -> MastError {
    MastError::Validation("invalid HTTP upstream URL".into())
}
fn invalid_injection() -> MastError {
    MastError::Validation("invalid HTTP Credential injection".into())
}
fn upstream_error(_: reqwest::Error) -> MastError {
    MastError::Upstream("HTTP upstream request failed".into())
}

fn sensitive_header(value: &str) -> MastResult<HeaderValue> {
    let mut header = HeaderValue::from_str(value).map_err(|_| invalid_injection())?;
    header.set_sensitive(true);
    Ok(header)
}

fn forbidden_injection_header(name: &HeaderName) -> bool {
    ROUTING_OVERRIDE_HEADERS.contains(&name.as_str())
        || matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "content-encoding"
                | "accept-encoding"
                | "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "keep-alive"
                | "te"
                | "transfer-encoding"
                | "trailer"
                | "upgrade"
        )
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "transfer-encoding",
        "trailer",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn substitute_headers(
    headers: &mut HeaderMap,
    placeholder: &str,
    secret: &str,
) -> MastResult<bool> {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| **name != header::AUTHORIZATION && !forbidden_injection_header(name))
        .cloned()
        .collect();
    let mut changed = false;
    for name in names {
        if !headers
            .get_all(&name)
            .iter()
            .any(|value| contains(value.as_bytes(), placeholder.as_bytes()))
        {
            continue;
        }
        let values = headers
            .get_all(&name)
            .iter()
            .map(|value| {
                if !contains(value.as_bytes(), placeholder.as_bytes()) {
                    return Ok(value.clone());
                }
                let value = value.to_str().map_err(|_| invalid_injection())?;
                let replacement =
                    Zeroizing::new(replace_bounded(value, placeholder, secret, 32 * 1024)?);
                sensitive_header(&replacement)
            })
            .collect::<MastResult<Vec<_>>>()?;
        headers.remove(&name);
        for value in values {
            headers.append(name.clone(), value);
        }
        changed = true;
    }
    Ok(changed)
}

fn replace_bounded(
    text: &str,
    placeholder: &str,
    replacement: &str,
    limit: usize,
) -> MastResult<String> {
    let count = text.matches(placeholder).count();
    let remaining = text.len() - count * placeholder.len();
    if count
        .saturating_mul(replacement.len())
        .saturating_add(remaining)
        > limit
    {
        return Err(MastError::Validation(
            "HTTP request too large after injection".into(),
        ));
    }
    Ok(text.replace(placeholder, replacement))
}

fn substitute_body(body: &Bytes, placeholder: &str, secret: &str) -> MastResult<Option<Bytes>> {
    let Ok(text) = std::str::from_utf8(body) else {
        if contains(body, placeholder.as_bytes()) {
            return Err(invalid_injection());
        }
        return Ok(None);
    };
    if !text.contains(placeholder) {
        return Ok(None);
    }
    let substituted = replace_bounded(text, placeholder, secret, MAX_HTTP_BODY)?;
    Ok(Some(Bytes::from_owner(Zeroizing::new(
        substituted.into_bytes(),
    ))))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn inject_cookie(headers: &mut HeaderMap, name: &str, secret: &str) -> MastResult<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        || !secret
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
    {
        return Err(invalid_injection());
    }
    let mut cookies = Zeroizing::new(String::new());
    for value in headers.get_all(header::COOKIE) {
        for cookie in value.to_str().map_err(|_| invalid_injection())?.split(';') {
            let cookie = cookie.trim();
            if cookie
                .split_once('=')
                .is_some_and(|(key, _)| key.trim() != name)
            {
                cookies.push_str(cookie);
                cookies.push_str("; ");
            }
        }
    }
    cookies.push_str(name);
    cookies.push('=');
    cookies.push_str(secret);
    headers.insert(header::COOKIE, sensitive_header(&cookies)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_pattern_validation() {
        for good in [
            "slack.com",
            "api.slack.com",
            "*.slack.com",
            "*.sub.example.com",
            "10.0.0.1",
            "::1",
        ] {
            assert!(is_valid_allowed_host_pattern(good), "should accept {good}");
        }
        for bad in [
            "",
            "*",
            "*.",
            "*.com",
            "*.127.0.0.1",
            "a.*.slack.com",
            "https://slack.com",
            "slack.com:443",
            "slack.com/api",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "has space.example.com",
        ] {
            assert!(!is_valid_allowed_host_pattern(bad), "should reject {bad}");
        }
    }

    #[test]
    fn forwards_to_connect_host_distinguishes_wildcard_from_alias() {
        let slack = HttpServiceConfig {
            allowed_hosts: vec!["*.slack.com".into()],
            ..Default::default()
        };
        assert!(slack.forwards_to_connect_host("slack.com"));
        assert!(slack.forwards_to_connect_host("team.slack.com"));
        assert_eq!(slack.host_match_specificity("team.slack.com"), Some(1));
        assert_eq!(slack.host_match_specificity("slack.com"), None);

        let google = HttpServiceConfig {
            allowed_hosts: vec![
                "www.googleapis.com".into(),
                "gmail.googleapis.com".into(),
                "*.googleapis.com".into(),
            ],
            ..Default::default()
        };
        assert!(google.forwards_to_connect_host("www.googleapis.com"));
        assert_eq!(
            google.host_match_specificity("gmail.googleapis.com"),
            Some(2)
        );
        assert_eq!(
            google.host_match_specificity("calendar.googleapis.com"),
            Some(1)
        );

        let local_alias = HttpServiceConfig {
            allowed_hosts: vec!["api.example.test".into(), "*.api.example.test".into()],
            ..Default::default()
        };
        assert!(!local_alias.forwards_to_connect_host("localhost"));
        assert!(!local_alias.forwards_to_connect_host("127.0.0.1"));
    }

    #[test]
    fn max_prefix_overlap_tracks_split_secrets() {
        let secrets = vec![Zeroizing::new("sk-secret-token-99".to_owned())];
        assert_eq!(
            max_prefix_overlap(b"data: {\"delta\":\"hello\"}\n\n", &secrets),
            0
        );
        assert_eq!(max_prefix_overlap(b"prefix sk-sec", &secrets), 6);
        assert_eq!(max_prefix_overlap(b"prefix s", &secrets), 1);
        assert_eq!(max_prefix_overlap(b"prefix sk-secX", &secrets), 0);
    }

    #[test]
    fn path_secret_validation() {
        assert!(is_safe_path_secret("123456789:AAHdqTcvCH1vGWJxf_Seof-SAs0"));
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a?b=1",
            "a#frag",
            "a%2fb",
            "has space",
            "line\nbreak",
        ] {
            assert!(!is_safe_path_secret(bad), "should reject {bad:?}");
        }
    }
}
