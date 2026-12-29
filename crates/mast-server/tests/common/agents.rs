//! The Agent's side: tokens, Grants, the MCP gateway, and Approval Requests for held calls.

use std::time::Duration;

use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};

use super::{Harness, Reply, id_of, respond};

/// Agents and Grants, managed by the signed-in User.
impl Harness {
    /// Returns the Agent's ID.
    pub async fn create_agent(&mut self, slug: &str) -> String {
        let agent = json!({ "slug": slug, "display_name": slug });
        let created = self.post("/agents", agent).await;
        id_of(&created.expect_status(StatusCode::CREATED)["agent"])
    }

    /// Returns the token in plaintext.
    pub async fn mint_token(&mut self, agent_id: &str) -> String {
        let path = format!("/agents/{agent_id}/tokens");
        let minted = self.post(&path, json!({ "label": "test" })).await;
        let minted = minted.expect_status(StatusCode::CREATED);
        minted["plaintext_token"].as_str().unwrap().to_owned()
    }

    /// Returns the Agent's ID and a token for it.
    pub async fn agent_with_token(&mut self, slug: &str) -> (String, String) {
        let agent_id = self.create_agent(slug).await;
        let token = self.mint_token(&agent_id).await;
        (agent_id, token)
    }

    /// Returns the Grant's DTO. Tools without a Policy Rule are denied.
    pub async fn grant(&mut self, agent_id: &str, service_id: &str, rules: Value) -> Value {
        let grant = self.try_grant(agent_id, service_id, rules).await;
        grant.expect_status(StatusCode::CREATED)["grant"].take()
    }

    pub async fn try_grant(&mut self, agent_id: &str, service_id: &str, rules: Value) -> Reply {
        let grant = json!({
            "agent_id": agent_id, "service_id": service_id,
            "unknown_tool_action": "deny", "rules": rules,
        });
        self.post("/grants", grant).await
    }
}

/// Requests from an Agent: a Bearer token, no cookie, no CSRF header. Paths are complete.
impl Harness {
    pub async fn as_agent(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut request = self.agent_request(method, path, token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        Reply::read(respond(request).await).await
    }

    /// One JSON-RPC message to an MCP endpoint.
    pub async fn mcp(&self, path: &str, token: &str, rpc: Value, session: Option<&str>) -> Reply {
        let request = self.mcp_request(path, token, rpc, session);
        Reply::read(respond(request).await).await
    }

    /// Initializes an MCP session and returns its ID.
    pub async fn mcp_session(&self, path: &str, token: &str) -> String {
        let started = self.mcp(path, token, initialize(), None).await;
        assert_eq!(started.status, StatusCode::OK, "{path}");
        let session = started.headers["mcp-session-id"].to_str().unwrap();
        session.to_owned()
    }

    /// An unsent [`Harness::as_agent`], for [`super::spawn`].
    pub fn agent_request(&self, method: Method, path: &str, token: &str) -> RequestBuilder {
        self.client
            .request(method, self.url(path))
            .bearer_auth(token)
    }

    /// An unsent [`Harness::mcp`], for [`super::spawn`].
    pub fn mcp_request(
        &self,
        path: &str,
        token: &str,
        rpc: Value,
        session: Option<&str>,
    ) -> RequestBuilder {
        let request = self
            .agent_request(Method::POST, path, token)
            .header("Accept", "application/json, text/event-stream")
            .json(&rpc);
        match session {
            Some(session) => request.header("mcp-session-id", session),
            None => request,
        }
    }
}

/// Approval Requests, as the signed-in User.
impl Harness {
    /// Waits until a call to the Service is held, and returns its Approval Request's DTO.
    /// Only a list without it is asked for again. Any other response fails the test.
    pub async fn wait_for_pending(&mut self, service_slug: &str) -> Value {
        for _ in 0..200 {
            let list = self.get("/approvals?status=pending").await;
            let list = list.expect_status(StatusCode::OK);
            let approvals = list["approvals"].as_array().expect("a list of approvals");
            if let Some(approval) = approvals.iter().find(|a| a["service_slug"] == service_slug) {
                return approval.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pending approval for {service_slug}");
    }

    pub async fn decide(&mut self, approval_id: &str, decision: Value) -> Reply {
        let path = format!("/approvals/{approval_id}/decide");
        self.post(&path, decision).await
    }
}

pub fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

pub fn initialize() -> Value {
    rpc(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        }),
    )
}

pub fn tool_call(id: u64, name: &str, arguments: Value) -> Value {
    rpc(
        id,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
}
