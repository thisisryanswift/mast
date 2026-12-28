//! Curated MCP endpoints backed by the Service gateway.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method};
use mast_core::*;
use mast_policy::{filter_tools_for_grant, is_reserved_tool_name};
use mast_store::Store;
use serde_json::{Value, json};

use crate::gateway::{McpGateway, McpHttpRequest, McpHttpResponse, Rpc, parse_request};

const TOOL_SEPARATOR: &str = "__";

/// Qualifies a tool name with its Bundle Service prefix.
pub fn prefix_tool_name(prefix: &str, tool_name: &str) -> String {
    format!("{prefix}{TOOL_SEPARATOR}{tool_name}")
}

/// Splits at the first separator so raw tool names may contain more separators.
pub fn split_prefixed_tool_name(name: &str) -> Option<(&str, &str)> {
    let (prefix, tool_name) = name.split_once(TOOL_SEPARATOR)?;
    (!prefix.is_empty() && !tool_name.is_empty()).then_some((prefix, tool_name))
}

pub struct BundleHttpRequest {
    /// Agent resolved by the HTTP router. The bearer token must match this Agent.
    pub agent: Agent,
    pub bundle: Bundle,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub now_ms: i64,
}

pub struct BundleGateway<S: Store + ?Sized> {
    gateway: Arc<McpGateway<S>>,
    store: Arc<S>,
}

struct GrantedService {
    prefix: String,
    service: Service,
    grant: Grant,
}

impl<S: Store + ?Sized + 'static> BundleGateway<S> {
    pub fn new(gateway: Arc<McpGateway<S>>, store: Arc<S>) -> Self {
        Self { gateway, store }
    }

    pub async fn handle_bundle_http(&self, req: BundleHttpRequest) -> MastResult<McpHttpResponse> {
        let agent = self
            .gateway
            .authenticate_agent(&req.headers, req.now_ms)
            .await?
            .agent;
        if agent.id != req.agent.id {
            return Err(MastError::Unauthorized("Valid Agent token required".into()));
        }
        if req.method != Method::POST {
            return Err(MastError::Validation(
                "Unsupported MCP Bundle HTTP method".into(),
            ));
        }
        let mut value = parse_request(&req.body)?;
        let rpc = Rpc::parse(&value)?;
        let services = self.granted_services(&req).await?;
        if services.is_empty() {
            if rpc.method == "tools/call" {
                self.audit(
                    &req,
                    "mcp.bundle_tool_call",
                    AuditDecision::Deny,
                    "No active Grant in Bundle",
                    json!({}),
                )
                .await?;
            }
            return Err(MastError::Forbidden("No active Grant in Bundle".into()));
        }
        match rpc.method {
            "initialize" => {
                let server_name = format!("mast-bundle-{}", req.bundle.slug);
                Ok(rpc.respond(json!({
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": server_name, "version": "0.1.0" },
                    "capabilities": { "tools": {} },
                })))
            }
            "tools/list" => {
                let tools = self.list_tools(services, req.now_ms).await?;
                self.audit(
                    &req,
                    "mcp.bundle_tools_list",
                    AuditDecision::Allow,
                    "Filtered Bundle tool catalog",
                    json!({"tool_count": tools.len()}),
                )
                .await?;
                Ok(rpc.respond(json!({"tools": tools})))
            }
            "tools/call" => {
                let target = value["params"]["name"]
                    .as_str()
                    .and_then(split_prefixed_tool_name)
                    .and_then(|(prefix, name)| {
                        services
                            .into_iter()
                            .find(|entry| entry.prefix == prefix)
                            .map(|entry| (entry.service.id, name.to_owned()))
                    });
                let Some((service_id, tool_name)) = target else {
                    let reason = "Bundle tool not found";
                    self.audit(
                        &req,
                        "mcp.bundle_tool_call",
                        AuditDecision::Deny,
                        reason,
                        json!({}),
                    )
                    .await?;
                    return Ok(rpc.refuse(json!({
                        "mast_error": "bundle_tool_not_found",
                        "reason": reason,
                    })));
                };
                value["params"]["name"] = Value::String(tool_name);
                self.gateway
                    .handle_pooled_post(McpHttpRequest {
                        method: req.method,
                        service_id,
                        endpoint_path: format!("/mcp/bundles/{}", req.bundle.slug),
                        headers: req.headers,
                        body: value.to_string().into(),
                        now_ms: req.now_ms,
                    })
                    .await
            }
            // Clients probe these eagerly on connect. Bundles expose no resources or
            // prompts, so answer with empty catalogs rather than an error.
            "resources/list" => Ok(rpc.respond(json!({"resources": []}))),
            "resources/templates/list" => Ok(rpc.respond(json!({"resourceTemplates": []}))),
            "prompts/list" => Ok(rpc.respond(json!({"prompts": []}))),
            "resources/read" | "prompts/get" => {
                Err(MastError::Forbidden("Unsupported MCP method".into()))
            }
            // The shared parser admits only these methods and the cases above.
            "ping" | "notifications/initialized" => Ok(rpc.respond(json!({}))),
            _ => unreachable!("validated MCP method"),
        }
    }

    async fn granted_services(&self, req: &BundleHttpRequest) -> MastResult<Vec<GrantedService>> {
        let mut entries = self.store.list_bundle_services(&req.bundle.id).await?;
        entries.sort_by(|left, right| {
            (left.position, &left.tool_prefix).cmp(&(right.position, &right.tool_prefix))
        });
        let mut services = Vec::new();
        for entry in entries {
            // Reserved separators cannot round-trip through the public namespace.
            if entry.tool_prefix.is_empty()
                || entry.tool_prefix.contains(TOOL_SEPARATOR)
                || entry.tool_prefix.ends_with('_')
            {
                continue;
            }
            let Some((service, grant)) = self
                .gateway
                .granted_service(&req.agent.id, &entry.service_id, req.now_ms)
                .await?
            else {
                continue;
            };
            services.push(GrantedService {
                prefix: entry.tool_prefix,
                service,
                grant,
            });
        }
        Ok(services)
    }

    async fn list_tools(
        &self,
        services: Vec<GrantedService>,
        now_ms: i64,
    ) -> MastResult<Vec<Value>> {
        let mut visible = Vec::new();
        for entry in services {
            let tools = match self.gateway.bundle_catalog(&entry.service, now_ms).await {
                Ok(tools) => tools,
                Err(_error) => {
                    // One un-enrolled, locked, or temporarily unreachable Service must not
                    // hide healthy Services in the same curated Bundle.
                    continue;
                }
            };
            // Live discovery may take time. Re-read the Grant and its Policy Rules
            // before exposing any catalog entries.
            let now = mast_core::now_ms().max(now_ms);
            let Some((_, grant)) = self
                .gateway
                .granted_service(&entry.grant.agent_id, &entry.service.id, now)
                .await?
                .filter(|(_, grant)| grant.id == entry.grant.id)
            else {
                continue;
            };
            let rules = self.store.list_policy_rules(&grant.id).await?;
            for tool in filter_tools_for_grant(&tools, Some(&grant), &rules, now) {
                if is_reserved_tool_name(&tool.name) {
                    continue;
                }
                let mut tool_json = json!({
                    "name": prefix_tool_name(&entry.prefix, &tool.name),
                    "inputSchema": tool.input_schema.unwrap_or_else(|| json!({"type":"object"})),
                });
                if let Some(description) = tool.description {
                    tool_json["description"] = Value::String(description);
                }
                // Untrusted upstream hints, passed through for client display only.
                // MAST policy enforcement never trusts them.
                if let Some(annotations) = tool.annotations {
                    tool_json["annotations"] = json!(annotations);
                }
                visible.push(tool_json);
            }
        }
        Ok(visible)
    }

    async fn audit(
        &self,
        req: &BundleHttpRequest,
        event: &str,
        decision: AuditDecision,
        reason: &str,
        mut metadata: Value,
    ) -> MastResult<()> {
        metadata["bundle_id"] = json!(req.bundle.id);
        self.store
            .append_audit_event(NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: req.now_ms,
                event_type: event.into(),
                actor_kind: ActorKind::Agent,
                actor_id: Some(req.agent.id.to_string()),
                owner_user_id: Some(req.bundle.owner_user_id.clone()),
                vault_id: None,
                service_id: None,
                credential_id: None,
                capability: None,
                decision,
                reason: reason.into(),
                sanitized_meta_json: metadata.to_string(),
            })
            .await?;
        Ok(())
    }
}
