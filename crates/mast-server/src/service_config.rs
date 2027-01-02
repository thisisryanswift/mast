//! What a Service may reach and how its Credential is injected: the `config_json` column.
//!
//! [`initial`] and [`patched`] are the only writers of a request's `proxy_config`. Both
//! return JSON the brokers and the MCP gateway can read, or refuse, and both insist on an
//! administrator for anything that opens private or loopback addresses.

use mast_broker::{HttpServiceConfig, canonicalize_request_path, is_valid_allowed_host_pattern};
use mast_core::*;
use mast_egress::{EgressPolicy, embedded_ipv4};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};

/// `http_upstream` injection & egress settings persisted in `service.config_json`.
/// `mcp_remote` accepts the egress settings only.
/// Both the Web UI names (`header_prefix`, `allowed_cidrs`) and the broker names
/// (`inject_prefix`, `allow_cidrs`) are accepted.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfigBody {
    header_prefix: Option<String>,
    inject_prefix: Option<String>,
    inject_header: Option<String>,
    inject_suffix: Option<String>,
    cookie_name: Option<String>,
    placeholder: Option<String>,
    allowed_cidrs: Option<Vec<String>>,
    allow_cidrs: Option<Vec<String>>,
    allowed_hosts: Option<Vec<String>>,
    allow_loopback: Option<bool>,
    allow_set_cookie: Option<bool>,
    path_prefix: Option<String>,
}

impl ProxyConfigBody {
    pub fn names_header(&self) -> bool {
        self.inject_header
            .as_deref()
            .is_some_and(|header| !header.trim().is_empty())
    }
}

/// Injection settings of a new Service that its Credential decides, not its `proxy_config`.
pub struct InjectionDefaults {
    /// The header named with the static secret, used unless `proxy_config` names one.
    pub static_header: Option<String>,
    pub allow_break_glass_checkout: bool,
}

/// The `config_json` of a new Service.
pub fn initial(
    auth: &AuthUser,
    kind: ServiceKind,
    upstream_url: Option<&str>,
    proxy: Option<ProxyConfigBody>,
    defaults: InjectionDefaults,
) -> ApiResult<String> {
    let proxy = proxy.unwrap_or_default();
    match kind {
        ServiceKind::HttpUpstream | ServiceKind::GenericSecret => {
            let config = new_http_config(proxy, defaults, upstream_url)?;
            require_egress_admin(auth, http_overrides_egress(&config))?;
            to_json(&config)
        }
        ServiceKind::McpRemote => {
            require_loopback_admin(auth, upstream_url)?;
            let config = McpEgressConfig {
                allow_cidrs: Vec::new(),
                allow_loopback: upstream_is_loopback(upstream_url),
                oauth_client_fingerprint: None,
            }
            .merge(proxy)?;
            require_egress_admin(auth, config.has_overrides())?;
            to_json(&config)
        }
        ServiceKind::SshTarget => {
            require_loopback_admin(auth, upstream_url)?;
            Ok("{}".to_owned())
        }
    }
}

/// The result of [`patched`].
pub struct PatchedConfig {
    pub config_json: String,
    /// Only an Admin may save this. The caller was one just now.
    pub requires_admin: bool,
}

/// Applies `patch` to the settings of `service`, whose `upstream_url` is already the new one.
/// Fields the patch leaves out keep their value.
pub fn patched(
    auth: &AuthUser,
    service: &Service,
    patch: ProxyConfigBody,
) -> ApiResult<PatchedConfig> {
    let (config_json, requires_admin) = match service.service_kind {
        ServiceKind::McpRemote => {
            let merged = McpEgressConfig::from_service(service)?.merge(patch)?;
            (to_json(&merged)?, merged.has_overrides())
        }
        ServiceKind::HttpUpstream => {
            let merged = merge_http_config(http_config(service), patch)?;
            (to_json(&merged)?, http_overrides_egress(&merged))
        }
        ServiceKind::SshTarget | ServiceKind::GenericSecret => {
            return Err(ApiError::validation(
                "proxy_config is only supported for http_upstream and mcp_remote services",
            ));
        }
    };
    require_egress_admin(auth, requires_admin)?;
    Ok(PatchedConfig {
        config_json,
        requires_admin,
    })
}

/// Updates the non-secret static OAuth client identity fingerprint stored in `service.config_json`
/// so [`service_revision`] covers static OAuth client changes without storing secret material.
pub fn set_oauth_client_fingerprint(
    service: &mut Service,
    fingerprint: Option<String>,
) -> ApiResult<()> {
    service.config_json = match service.service_kind {
        ServiceKind::McpRemote => {
            let mut config = McpEgressConfig::from_service(service)?;
            config.oauth_client_fingerprint = fingerprint;
            to_json(&config)?
        }
        ServiceKind::HttpUpstream | ServiceKind::GenericSecret => {
            let mut config = http_config(service);
            config.oauth_client_fingerprint = fingerprint;
            to_json(&config)?
        }
        ServiceKind::SshTarget => service.config_json.clone(),
    };
    Ok(())
}

fn to_json(config: &impl Serialize) -> ApiResult<String> {
    serde_json::to_string(config).map_err(|_| ApiError::internal())
}

fn http_config(service: &Service) -> HttpServiceConfig {
    serde_json::from_str(&service.config_json).unwrap_or_default()
}

/// Whether an edit from `before` to `after` lets a Service reach a host it could not reach.
///
/// An `http_upstream` Service has two ways out: CONNECT requests to the hosts it lists, and the
/// reverse proxy, which always sends to the host of `upstream_url`. A wildcard is not taken for
/// the hosts it covers, so this may report a host that was reachable, but never misses one.
pub fn reaches_new_host(before: &Service, after: &Service) -> bool {
    let known = effective_hosts(before);
    if effective_hosts(after)
        .iter()
        .any(|host| !known.contains(host))
    {
        return true;
    }
    let (from, to) = (upstream_host(before), upstream_host(after));
    // CONNECT requests only go to other listed hosts if the upstream's own is listed.
    let could_reach =
        |to| from.as_ref().is_some_and(|from| known.contains(from)) && known.contains(to);
    to != from && to.as_ref().is_some_and(|to| !could_reach(to))
}

fn upstream_host(service: &Service) -> Option<String> {
    let url = Url::parse(service.upstream_url.as_deref()?).ok()?;
    url.host_str().map(str::to_ascii_lowercase)
}

/// The hosts a Service may be used for: those an `http_upstream` Service lists, or else the one
/// of its upstream URL.
fn effective_hosts(service: &Service) -> Vec<String> {
    if service.service_kind == ServiceKind::HttpUpstream {
        let listed = http_config(service).allowed_hosts;
        if !listed.is_empty() {
            return listed
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
        }
    }
    upstream_host(service).into_iter().collect()
}

fn http_overrides_egress(config: &HttpServiceConfig) -> bool {
    config.allow_loopback || !config.allow_cidrs.is_empty()
}

/// The whole `config_json` of an `mcp_remote` Service, read by
/// [`mast_mcp::service_egress_policy`].
#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct McpEgressConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_loopback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth_client_fingerprint: Option<String>,
}

impl McpEgressConfig {
    fn from_service(service: &Service) -> ApiResult<Self> {
        serde_json::from_str(&service.config_json).map_err(|_| ApiError::internal())
    }

    /// Applies a request's `proxy_config`, of which MCP Services support only egress.
    fn merge(self, patch: ProxyConfigBody) -> ApiResult<Self> {
        let ProxyConfigBody {
            allowed_cidrs,
            allow_cidrs,
            allow_loopback,
            header_prefix: None,
            inject_prefix: None,
            inject_header: None,
            inject_suffix: None,
            cookie_name: None,
            placeholder: None,
            allowed_hosts: None,
            allow_set_cookie: None,
            path_prefix: None,
        } = patch
        else {
            return Err(ApiError::validation(
                "mcp_remote services support only allowed_cidrs and allow_loopback in proxy_config",
            ));
        };
        Ok(Self {
            allow_cidrs: match allowed_cidrs.or(allow_cidrs) {
                Some(raw) => clean_cidrs(raw)?,
                None => self.allow_cidrs,
            },
            allow_loopback: allow_loopback.unwrap_or(self.allow_loopback),
            oauth_client_fingerprint: self.oauth_client_fingerprint,
        })
    }

    fn has_overrides(&self) -> bool {
        self.allow_loopback || !self.allow_cidrs.is_empty()
    }
}

fn new_http_config(
    proxy: ProxyConfigBody,
    defaults: InjectionDefaults,
    upstream_url: Option<&str>,
) -> ApiResult<HttpServiceConfig> {
    let allow_cidrs = clean_cidrs(
        proxy
            .allowed_cidrs
            .or(proxy.allow_cidrs)
            .unwrap_or_default(),
    )?;
    let allowed_hosts = clean_hosts(proxy.allowed_hosts.unwrap_or_default())?;
    let inject_header = clean_header(clean_opt(proxy.inject_header).or(defaults.static_header))?;
    let placeholder = clean_placeholder(proxy.placeholder)?;
    let inject_prefix = clean_affix(proxy.header_prefix.or(proxy.inject_prefix))?;
    let inject_suffix = clean_affix(proxy.inject_suffix)?;
    let path_prefix = validate_path_prefix(proxy.path_prefix)?;
    Ok(HttpServiceConfig {
        allowed_hosts,
        path_prefix,
        inject_header,
        inject_prefix,
        inject_suffix,
        cookie_name: clean_opt(proxy.cookie_name),
        placeholder,
        allow_cidrs,
        allow_loopback: proxy
            .allow_loopback
            .unwrap_or_else(|| upstream_is_loopback(upstream_url)),
        allow_break_glass_checkout: defaults.allow_break_glass_checkout,
        allow_set_cookie: proxy.allow_set_cookie.unwrap_or(false),
        oauth_client_fingerprint: None,
    })
}

fn merge_http_config(
    existing: HttpServiceConfig,
    patch: ProxyConfigBody,
) -> ApiResult<HttpServiceConfig> {
    /// A blank value clears a setting; only leaving it out keeps it.
    fn merge(
        sent: Option<String>,
        saved: Option<String>,
        clean: fn(Option<String>) -> ApiResult<Option<String>>,
    ) -> ApiResult<Option<String>> {
        if sent.is_some() {
            clean(sent)
        } else {
            Ok(saved)
        }
    }
    let allow_cidrs = match patch.allowed_cidrs.or(patch.allow_cidrs) {
        Some(cidrs) => clean_cidrs(cidrs)?,
        None => existing.allow_cidrs,
    };
    let allowed_hosts = match patch.allowed_hosts {
        Some(hosts) => clean_hosts(hosts)?,
        None => existing.allowed_hosts,
    };
    let inject_header = merge(patch.inject_header, existing.inject_header, clean_header)?;
    let prefix = patch.header_prefix.or(patch.inject_prefix);
    let inject_prefix = merge(prefix, existing.inject_prefix, clean_affix)?;
    let inject_suffix = merge(patch.inject_suffix, existing.inject_suffix, clean_affix)?;
    let placeholder = merge(patch.placeholder, existing.placeholder, clean_placeholder)?;
    let path_prefix = merge(
        patch.path_prefix,
        existing.path_prefix,
        validate_path_prefix,
    )?;
    Ok(HttpServiceConfig {
        allowed_hosts,
        path_prefix,
        inject_header,
        inject_prefix,
        inject_suffix,
        cookie_name: merge(patch.cookie_name, existing.cookie_name, |name| {
            Ok(clean_opt(name))
        })?,
        placeholder,
        allow_cidrs,
        allow_loopback: patch.allow_loopback.unwrap_or(existing.allow_loopback),
        allow_break_glass_checkout: existing.allow_break_glass_checkout,
        allow_set_cookie: patch.allow_set_cookie.unwrap_or(existing.allow_set_cookie),
        oauth_client_fingerprint: existing.oauth_client_fingerprint,
    })
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Accepts exactly what the egress guard can parse later.
fn clean_cidrs(raw: Vec<String>) -> ApiResult<Vec<String>> {
    let cidrs: Vec<String> = raw
        .into_iter()
        .map(|c| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .collect();
    if cidrs.len() > 64 || EgressPolicy::parse(&cidrs, false).is_err() {
        return Err(ApiError::validation(
            "proxy_config.allowed_cidrs must be valid CIDR blocks",
        ));
    }
    Ok(cidrs)
}

fn clean_hosts(raw: Vec<String>) -> ApiResult<Vec<String>> {
    let hosts: Vec<String> = raw
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if hosts.len() > 64 || hosts.iter().any(|h| !is_valid_allowed_host_pattern(h)) {
        return Err(ApiError::validation(
            "proxy_config.allowed_hosts entries must be valid hostnames, IPs, or *.domain.tld wildcards",
        ));
    }
    Ok(hosts)
}

fn clean_header(raw: Option<String>) -> ApiResult<Option<String>> {
    let header = clean_opt(raw).map(|h| h.to_ascii_lowercase());
    if let Some(name) = &header {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(ApiError::validation("inject header name is invalid"));
        }
        if name == "x-mast-approval-proof" {
            return Err(ApiError::validation(
                "X-MAST-Approval-Proof is reserved for signed Passkey approval proofs",
            ));
        }
    }
    Ok(header)
}

/// A prefix or suffix around the secret. Kept as sent: its spaces matter.
fn clean_affix(raw: Option<String>) -> ApiResult<Option<String>> {
    if let Some(value) = &raw
        && (value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err(ApiError::validation("inject prefix/suffix is invalid"));
    }
    Ok(raw.filter(|value| !value.is_empty()))
}

fn clean_placeholder(raw: Option<String>) -> ApiResult<Option<String>> {
    let placeholder = clean_opt(raw);
    if placeholder.as_ref().is_some_and(|p| p.len() > 256) {
        return Err(ApiError::validation(
            "proxy_config.placeholder must be 1-256 characters",
        ));
    }
    Ok(placeholder)
}

/// `proxy_config.path_prefix`: empty, or a `/`-rooted literal (optional trailing `*`)
/// of at most 256 characters with no `..` segments or control characters.
fn validate_path_prefix(raw: Option<String>) -> ApiResult<Option<String>> {
    let Some(prefix) = raw.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    if prefix.len() > 256
        || !prefix.starts_with('/')
        || prefix.contains("..")
        || prefix
            .chars()
            .any(|c| c.is_control() || c == '?' || c == '#')
        // The broker re-canonicalizes this on every request, and one Service it cannot
        // parse would fail routing for the whole Vault.
        || canonicalize_request_path(prefix.strip_suffix('*').unwrap_or(&prefix)).is_err()
    {
        return Err(ApiError::validation(
            "proxy_config.path_prefix must be a valid URL path starting with '/', be at most 256 characters, and not contain '..'",
        ));
    }
    Ok(Some(prefix))
}

pub fn require_egress_admin(auth: &AuthUser, has_overrides: bool) -> ApiResult<()> {
    if has_overrides && auth.user.role != UserRole::Admin {
        return Err(ApiError::forbidden(
            "Private or loopback egress overrides require an administrator",
        ));
    }
    Ok(())
}

/// The normalized `upstream_url` of anything but an SSH host group.
pub fn parse_upstream_url(raw: &str) -> ApiResult<String> {
    let url = Url::parse(raw.trim())
        .map_err(|_| ApiError::validation("upstream_url is not a valid URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::validation(
            "upstream_url must be an https URL (or http on loopback) without credentials",
        ));
    }
    if url.scheme() == "http" && !is_loopback(&url) {
        return Err(ApiError::validation(
            "non-loopback upstream_url must use https",
        ));
    }
    Ok(url.to_string())
}

pub fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

fn upstream_is_loopback(upstream_url: Option<&str>) -> bool {
    upstream_url
        .and_then(|raw| Url::parse(raw).ok())
        .is_some_and(|url| is_loopback(&url))
}

/// Stricter than [`is_loopback`], which also decides where plain HTTP is acceptable: covers
/// IPv4 loopback written inside an IPv6 address and every name RFC 6761 maps to loopback.
pub fn reaches_loopback(upstream_url: Option<&str>) -> bool {
    let Some(url) = upstream_url.and_then(|raw| Url::parse(raw).ok()) else {
        return false;
    };
    is_loopback(&url)
        || match url.host() {
            Some(url::Host::Ipv6(ip)) => embedded_ipv4(ip).iter().any(|ip| ip.is_loopback()),
            Some(url::Host::Domain(d)) => {
                let d = d.trim_end_matches('.');
                d == "localhost" || d.ends_with(".localhost")
            }
            _ => false,
        }
}

pub fn require_loopback_admin(auth: &AuthUser, upstream_url: Option<&str>) -> ApiResult<()> {
    if reaches_loopback(upstream_url) && auth.user.role != UserRole::Admin {
        return Err(ApiError::forbidden(
            "Loopback upstream URLs require an administrator",
        ));
    }
    Ok(())
}
