//! Central MCP OAuth 2.1 Gateway (Streamable HTTP + legacy SSE + DCR/PKCE + singleflight refresh).

pub mod bundle;
pub mod gateway;
pub mod jit_hook;
pub mod oauth;
mod scopes;
mod sse;

pub use bundle::{BundleGateway, BundleHttpRequest, prefix_tool_name, split_prefixed_tool_name};
pub use gateway::*;
pub use jit_hook::*;
pub use oauth::*;
pub use scopes::{
    MAX_SCOPE_BYTES, MAX_SCOPE_PARAMETER_BYTES, MAX_SCOPES, split_scopes, static_client_scopes,
};
