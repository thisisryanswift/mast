//! Servers that MAST talks to.

use mast_server::demo::DemoServers;
use reqwest::StatusCode;
use reqwest::header::LOCATION;
use serde_json::json;

use super::{Harness, id_of, respond};

/// Serves `app` on a loopback port until the test ends. Returns its base URL.
pub async fn serve(app: axum::Router) -> String {
    let listener = loopback().await;
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// The demo OAuth-protected MCP and HTTP upstream, and an ntfy server.
pub async fn demo_servers() -> DemoServers {
    DemoServers::start(loopback().await, loopback().await)
        .await
        .unwrap()
}

pub async fn loopback() -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()
}

impl Harness {
    /// Creates an `mcp_remote` Service for the demo upstream and completes OAuth 2.1
    /// (DCR + PKCE) through `/oauth/callback`. Returns the Service's ID.
    pub async fn connect_dns(&mut self, demo: &DemoServers, vault_id: &str, slug: &str) -> String {
        let service = json!({
            "slug": slug, "display_name": "Demo DNS", "service_kind": "mcp_remote",
            "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http",
            "auth_mode": "oauth21", "audit_redaction_mode": "truncated_scrubbed"
        });
        let id = id_of(&self.create_service(vault_id, service).await);
        let path = format!("/services/{id}/oauth/start");
        let started = self
            .post(&path, json!({ "callback_mode": "server_callback" }))
            .await
            .expect_status(StatusCode::OK);
        let callback = self
            .authorize(started["authorize_url"].as_str().unwrap())
            .await;
        let done = respond(self.client.get(&callback)).await;
        assert_eq!(done.status(), StatusCode::SEE_OTHER);
        let location = done.headers()[LOCATION].to_str().unwrap();
        let connected = format!("/services?oauth=connected&service={slug}");
        assert!(
            location.ends_with(&connected),
            "the OAuth callback did not report this Service as connected"
        );
        id
    }

    /// Consents at the demo authorization server and returns where it redirects to.
    pub async fn authorize(&self, authorize_url: &str) -> String {
        let url = format!("{authorize_url}&auto_approve=1");
        let response = respond(self.client.get(url)).await;
        let status = response.status();
        assert!(status.is_redirection(), "authorize returned {status}");
        response.headers()[LOCATION].to_str().unwrap().to_owned()
    }
}
