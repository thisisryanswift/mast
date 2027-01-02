//! Curated MCP endpoints backed by the Service gateway.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method};
use mast_core::*;
use mast_policy::{filter_tools_for_grant, is_reserved_tool_name};
use mast_store::Store;
use serde_json::{Value, json};

use crate::gateway::{
    McpGateway, McpHttpRequest, McpHttpResponse, Rpc, cached_tools, parse_request,
};
use crate::protocol::{
    LATEST_MCP_PROTOCOL_VERSION, discover_result, finalize_local_rpc_response,
    has_valid_mcp_header_schema, method_not_allowed_response, negotiate_initialize_version,
    sanitize_downstream_request, set_protocol_header, validate_incoming_mcp_param_headers,
    validate_post_protocol,
};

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
        let verified = self
            .gateway
            .authenticate_agent(&req.headers, req.now_ms)
            .await?;
        let token_attr = verified.token_attribution();
        let agent = verified.agent;
        if agent.id != req.agent.id {
            return Err(MastError::Unauthorized("Valid Agent token required".into()));
        }
        let services = self.granted_services(&req).await?;
        if req.method != Method::POST {
            if services.is_empty() {
                return Err(MastError::Forbidden("No active Grant in Bundle".into()));
            }
            return Ok(method_not_allowed_response(
                "POST",
                "MCP Bundles support POST only",
            ));
        }
        let mut value = parse_request(&req.body)?;
        {
            let rpc = Rpc::parse(&value)?;
            if services.is_empty() {
                if rpc.method == "tools/call" {
                    self.store
                        .append_audit_event(
                            AuditRecord::BundleCallDenied {
                                agent: &req.agent.id,
                                token: Some(&token_attr),
                                bundle: &req.bundle,
                                reason: "No active Grant in Bundle",
                            }
                            .at(req.now_ms),
                        )
                        .await?;
                }
                return Err(MastError::Forbidden("No active Grant in Bundle".into()));
            }
        }
        let effective_ver = {
            let rpc = Rpc::parse(&value)?;
            match validate_post_protocol(&req.headers, &rpc) {
                Ok(ver) => ver,
                Err(response) => return Ok(response),
            }
        };
        sanitize_downstream_request(&mut value)?;
        let rpc = Rpc::parse(&value)?;
        let mut response = match rpc.method {
            "server/discover" => {
                let server_name = format!("mast-bundle-{}", req.bundle.slug);
                let mut resp = rpc.respond(discover_result(&server_name, None, false));
                set_protocol_header(
                    &mut resp.headers,
                    effective_ver.unwrap_or(LATEST_MCP_PROTOCOL_VERSION),
                );
                return Ok(resp);
            }
            "initialize" => {
                let requested = value
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .or(effective_ver);
                let negotiated = negotiate_initialize_version(requested);
                let server_name = format!("mast-bundle-{}", req.bundle.slug);
                let mut resp = rpc.respond(json!({
                    "protocolVersion": negotiated,
                    "serverInfo": { "name": server_name, "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} },
                }));
                set_protocol_header(&mut resp.headers, negotiated);
                return Ok(resp);
            }
            "tools/list" => {
                let tools = self.list_tools(services, req.now_ms).await?;
                self.store
                    .append_audit_event(
                        AuditRecord::BundleToolsListed {
                            agent: &req.agent.id,
                            token: Some(&token_attr),
                            bundle: &req.bundle,
                            tool_count: tools.len(),
                        }
                        .at(req.now_ms),
                    )
                    .await?;
                rpc.respond(json!({"tools": tools}))
            }
            "tools/call" => {
                let target = value["params"]["name"]
                    .as_str()
                    .and_then(split_prefixed_tool_name)
                    .and_then(|(prefix, name)| {
                        services
                            .into_iter()
                            .find(|entry| entry.prefix == prefix)
                            .map(|entry| (entry.service, name.to_owned()))
                    });
                let Some((service, tool_name)) = target else {
                    let reason = "Bundle tool not found";
                    self.store
                        .append_audit_event(
                            AuditRecord::BundleCallDenied {
                                agent: &req.agent.id,
                                token: Some(&token_attr),
                                bundle: &req.bundle,
                                reason,
                            }
                            .at(req.now_ms),
                        )
                        .await?;
                    let mut refusal = rpc.refuse(json!({
                        "mast_error": "bundle_tool_not_found",
                        "reason": reason,
                    }));
                    finalize_local_rpc_response(&mut refusal, rpc.method, effective_ver)?;
                    if let Some(ver) = effective_ver {
                        set_protocol_header(&mut refusal.headers, ver);
                    }
                    return Ok(refusal);
                };
                {
                    let cached_schema = cached_tools(&service).ok().and_then(|tools| {
                        tools
                            .into_iter()
                            .find(|t| t.name == tool_name)
                            .and_then(|t| t.input_schema)
                    });
                    if let Err(response) = validate_incoming_mcp_param_headers(
                        &req.headers,
                        cached_schema.as_ref(),
                        &rpc,
                        effective_ver,
                    ) {
                        return Ok(response);
                    }
                }
                value["params"]["name"] = Value::String(tool_name);
                return self
                    .gateway
                    .handle_pooled_post(
                        McpHttpRequest {
                            method: req.method,
                            service_id: service.id,
                            endpoint_path: format!("/mcp/bundles/{}", req.bundle.slug),
                            headers: req.headers,
                            body: value.to_string().into(),
                            now_ms: req.now_ms,
                        },
                        effective_ver,
                    )
                    .await;
            }
            // Clients probe these eagerly on connect. Bundles expose no resources or
            // prompts, so answer with empty catalogs rather than an error.
            "resources/list" => rpc.respond(json!({"resources": []})),
            "resources/templates/list" => rpc.respond(json!({"resourceTemplates": []})),
            "prompts/list" => rpc.respond(json!({"prompts": []})),
            "resources/read" | "prompts/get" => {
                return Err(MastError::Forbidden("Unsupported MCP method".into()));
            }
            // The shared parser admits only these methods and the cases above.
            "ping" | "notifications/initialized" => rpc.respond(json!({})),
            _ => unreachable!("validated MCP method"),
        };
        finalize_local_rpc_response(&mut response, rpc.method, effective_ver)?;
        if response.status.is_success()
            && let Some(ver) = effective_ver
        {
            set_protocol_header(&mut response.headers, ver);
        }
        Ok(response)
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
                if is_reserved_tool_name(&tool.name)
                    || !has_valid_mcp_header_schema(tool.input_schema.as_ref())
                {
                    continue;
                }
                let mut tool_json = json!({
                    "name": prefix_tool_name(&entry.prefix, &tool.name),
                    "inputSchema": tool.input_schema.unwrap_or_else(|| json!({"type":"object"})),
                });
                if let Some(title) = tool.title {
                    tool_json["title"] = Value::String(title);
                }
                if let Some(description) = tool.description {
                    tool_json["description"] = Value::String(description);
                }
                if let Some(output_schema) = tool.output_schema {
                    tool_json["outputSchema"] = output_schema;
                }
                if let Some(icons) = tool.icons {
                    tool_json["icons"] = icons;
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
}
