//! Central MCP OAuth 2.1 Gateway (Streamable HTTP + legacy SSE + DCR/PKCE + singleflight refresh).

pub mod bundle;
mod endpoint;
pub mod gateway;
pub mod jit_hook;
pub mod oauth;
pub mod protocol;
mod scopes;
mod sse;
mod static_secret;
mod upstream_auth;

pub use bundle::{BundleGateway, BundleHttpRequest, prefix_tool_name, split_prefixed_tool_name};
pub use endpoint::{discovery_resource, service_egress_policy};
pub use gateway::*;
pub use jit_hook::*;
pub use oauth::*;
pub use protocol::{
    ERR_HEADER_MISMATCH, ERR_UNSUPPORTED_PROTOCOL_VERSION, LATEST_HANDSHAKE_PROTOCOL_VERSION,
    LATEST_MCP_PROTOCOL_VERSION, SUPPORTED_MCP_PROTOCOL_VERSIONS, decode_mcp_name, encode_mcp_name,
    negotiate_initialize_version, supported_version,
};
pub use scopes::{
    MAX_SCOPE_BYTES, MAX_SCOPE_PARAMETER_BYTES, MAX_SCOPES, split_scopes, static_client_scopes,
};
pub use static_secret::StaticSecretPayload;
pub use upstream_auth::UpstreamAuthHeader;
