//! The static secret of an MCP Service, read straight from its Credential slot.

use http::header::HeaderName;
use mast_access::credential::CredentialSlots;
use mast_core::*;
use mast_store::Store;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::endpoint::upstream_auth;
use crate::upstream_auth::UpstreamAuthHeader;

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct StaticSecretPayload {
    pub header_name: Option<String>,
    pub value: String,
}

/// The header for a `static_bearer` or `static_header` Service.
pub(crate) async fn auth_header<S: Store + ?Sized>(
    slots: &CredentialSlots<S>,
    service: &Service,
    now_ms: i64,
) -> MastResult<UpstreamAuthHeader> {
    let (credential, secret): (_, StaticSecretPayload) = slots
        .load(service, CredentialKind::StaticSecret)
        .await?
        .ok_or_else(|| upstream_auth("Missing upstream Credential"))?;
    if credential
        .expires_at
        .is_some_and(|expires| expires <= now_ms)
    {
        return Err(upstream_auth("Expired upstream Credential"));
    }
    if service.auth_mode == AuthMode::StaticBearer {
        return UpstreamAuthHeader::bearer(&credential, &secret.value);
    }
    let name = secret
        .header_name
        .as_ref()
        .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .filter(|name| !reserved_header(name) && !secret.value.is_empty())
        .ok_or_else(|| upstream_auth("Invalid static Credential header"))?;
    UpstreamAuthHeader::new(&credential, name, &secret.value)
}

/// Headers MAST or the HTTP client sets, or that change how a message is framed or read. A
/// static Credential in one of these would conflict with the transport (`Authorization` is
/// allowed for `static_header` Services such as `Authorization: Basic ...` or `Token ...`, since
/// `send_once` never forwards the Agent's incoming `Authorization` header).
fn reserved_header(name: &HeaderName) -> bool {
    name.as_str().starts_with("mcp-param-")
        || matches!(
            name.as_str(),
            "accept"
                | "accept-encoding"
                | "connection"
                | "content-length"
                | "content-type"
                | "cookie"
                | "host"
                | "last-event-id"
                | "mcp-method"
                | "mcp-name"
                | "mcp-protocol-version"
                | "mcp-session-id"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        )
}
