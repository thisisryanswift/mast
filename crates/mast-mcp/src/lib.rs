//! Central MCP OAuth 2.1 Gateway (Streamable HTTP + legacy SSE + DCR/PKCE + singleflight refresh).

pub mod gateway;
pub mod jit_hook;
pub mod oauth;
mod sse;

pub use gateway::*;
pub use jit_hook::*;
pub use oauth::*;
