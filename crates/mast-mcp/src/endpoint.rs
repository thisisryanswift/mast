//! The endpoints of a Service and which of them may be contacted.

use mast_core::*;
use mast_egress::EgressPolicy;
use serde::Deserialize;
use url::Url;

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

/// Checks an `upstream_url` the way OAuth discovery does before it contacts anything.
pub fn discovery_resource(upstream_url: &str) -> MastResult<Url> {
    let resource = endpoint_url(upstream_url)?;
    require_secure_discovery(&resource, &resource)?;
    Ok(resource)
}

pub(crate) fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

pub(crate) fn require_secure_discovery(parent: &Url, endpoint: &Url) -> MastResult<()> {
    if endpoint.scheme() == "https"
        || (parent.scheme() == "http" && loopback(parent) && loopback(endpoint))
    {
        return Ok(());
    }
    Err(upstream("Insecure OAuth discovery endpoint"))
}

/// A policy refusal is reported as such, so that an Admin knows what to change.
pub(crate) fn send_error(error: &reqwest::Error, reason: &str) -> MastError {
    mast_egress::blocked_error(error).unwrap_or_else(|| upstream(reason))
}

pub(crate) fn upstream(reason: &str) -> MastError {
    MastError::Upstream(reason.into())
}

pub(crate) fn upstream_auth(reason: &str) -> MastError {
    MastError::UpstreamAuth(reason.into())
}
