//! Self-contained live-demo companion servers used by `mast demo-upstream`,
//! `scripts/demo.sh`, and the end-to-end tests:
//!
//! 1. A mock "DNS provider" remote MCP server protected by OAuth 2.1: RFC 9728
//!    protected resource metadata, RFC 8414 AS metadata, RFC 7591 Dynamic Client
//!    Registration, PKCE (S256), RFC 9207 `iss`, and rotating refresh tokens. It speaks
//!    both Streamable HTTP (`/mcp`) and legacy SSE (`/sse` + `/messages`).
//!    It also serves a tiny Bearer-protected HTTP API (`/api/v1/ping`,
//!    `/api/v1/widgets`) for the `http_upstream` reverse-proxy demo.
//! 2. A local ntfy-compatible receiver that records every pushed alert and exposes
//!    them at `GET /_demo/alerts`.
//!
//! Everything is in-memory, demo-only, and never contacts the network.

mod ntfy;
mod upstream;

pub use ntfy::{NtfyAlert, NtfyReceiver};
pub use upstream::{DEMO_HTTP_TOKEN, DEMO_HTTP_TOKEN_ROTATED, DemoUpstream, ExecutedTool};

use tokio::net::TcpListener;

/// Both demo servers, running in background tasks until dropped.
pub struct DemoServers {
    pub upstream: DemoUpstream,
    pub ntfy: NtfyReceiver,
}

impl DemoServers {
    pub async fn start(upstream: TcpListener, ntfy: TcpListener) -> std::io::Result<Self> {
        Ok(Self {
            upstream: DemoUpstream::start(upstream).await?,
            ntfy: NtfyReceiver::start(ntfy).await?,
        })
    }
}

/// Aborts the background server task when dropped.
pub(crate) struct TaskGuard(pub tokio::task::JoinHandle<()>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
