//! Tool, resource and prompt catalogs: discovery, caching and policy filtering.

use std::collections::{HashMap, HashSet};

use http::{Method, StatusCode};
use mast_core::*;
use mast_policy::{
    PolicyDecision, PolicyInput, evaluate_policy, filter_tools_for_grant, is_reserved_tool_name,
};
use mast_store::Store;
use serde_json::{Value, json};

use super::access::{CallAccess, require_service};
use super::audit::AuditOutcome;
use super::rpc::Rpc;
use super::transport::{
    Caller, Handshake, PROTOCOL_HEADER, PostResult, RPC_TIMEOUT, Transport, internal_request,
};
use super::{McpGateway, McpHttpRequest, McpHttpResponse};
use crate::oauth::{service_endpoint, upstream};
use crate::sse;

pub(super) const METHOD_NOT_FOUND: i64 = -32601;

/// Bounds a cached catalog across all pages. Matches the Policy Rule limit per Grant, so a
/// Grant Preset can always give every tool a rule.
const MAX_CATALOG_TOOLS: usize = 2000;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;

/// Catalog methods besides `tools/list`. Upstreams that do not implement them answer with a
/// clean empty catalog instead of an error.
#[derive(Clone, Copy)]
pub(super) enum CatalogKind {
    Resources,
    ResourceTemplates,
    Prompts,
}

impl CatalogKind {
    const ALL: [Self; 3] = [Self::Resources, Self::ResourceTemplates, Self::Prompts];

    pub(super) fn from_method(method: &str) -> Option<Self> {
        match method {
            "resources/list" => Some(Self::Resources),
            "resources/templates/list" => Some(Self::ResourceTemplates),
            "prompts/list" => Some(Self::Prompts),
            _ => None,
        }
    }

    pub(super) fn result_key(self) -> &'static str {
        match self {
            Self::Resources => "resources",
            Self::ResourceTemplates => "resourceTemplates",
            Self::Prompts => "prompts",
        }
    }

    /// The Policy Rule capability of one catalog entry.
    fn capability(self, item: &Value) -> Option<String> {
        let (field, namespace) = match self {
            Self::Resources => ("uri", "resource"),
            Self::ResourceTemplates => ("uriTemplate", "resource"),
            Self::Prompts => ("name", "prompt"),
        };
        Some(format!("{namespace}:{}", item.get(field)?.as_str()?))
    }

    pub(super) fn outcome(
        self,
        credential: Option<CredentialId>,
        unsupported: bool,
    ) -> AuditOutcome<'static> {
        let (event, reason) = match (self, unsupported) {
            (Self::Prompts, false) => ("mcp.prompts_list", "Prompt catalog forwarded"),
            (Self::Prompts, true) => ("mcp.prompts_list", "Upstream has no prompts"),
            (_, false) => ("mcp.resources_list", "Resource catalog forwarded"),
            (_, true) => ("mcp.resources_list", "Upstream has no resources"),
        };
        AuditOutcome {
            event,
            capability: None,
            decision: AuditDecision::Allow,
            reason,
            credential,
            metadata: json!({"method": self.method()}),
        }
    }

    pub(super) fn method(self) -> &'static str {
        match self {
            Self::Resources => "resources/list",
            Self::ResourceTemplates => "resources/templates/list",
            Self::Prompts => "prompts/list",
        }
    }
}

#[derive(Default)]
pub(super) struct Catalog {
    pub(super) tools: Vec<DiscoveredTool>,
    pub(super) cursor: Option<String>,
    pub(super) seen: HashSet<String>,
    names: HashSet<String>,
    bytes: usize,
}

impl Catalog {
    pub(super) fn request(&self) -> Value {
        let mut request = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        if let Some(cursor) = &self.cursor {
            request["params"] = json!({"cursor": cursor});
        }
        request
    }

    pub(super) fn append(&mut self, value: Value) -> MastResult<bool> {
        let page = tool_list(&value["result"])?;
        // A name repeated on a later page would leave it unclear which tool a rule is for.
        if !page.iter().all(|tool| self.names.insert(tool.name.clone())) {
            return Err(upstream("Duplicate upstream tool name"));
        }
        self.bytes += value["result"]["tools"].to_string().len();
        self.tools.extend(page);
        if self.tools.len() > MAX_CATALOG_TOOLS || self.bytes > MAX_CATALOG_BYTES {
            return Err(upstream(
                "Upstream tool catalog is too large (limit 2000 tools, 16 MiB)",
            ));
        }
        let next = value["result"].get("nextCursor");
        let Some(cursor) = next else { return Ok(true) };
        let cursor = cursor
            .as_str()
            .filter(|cursor| {
                !cursor.is_empty()
                    && self.seen.len() < 256
                    && self.seen.insert((*cursor).to_owned())
            })
            .ok_or_else(|| upstream("Invalid MCP tool catalog cursor"))?;
        self.cursor = Some(cursor.to_owned());
        Ok(false)
    }
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub async fn sync_service_tools(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
        require_service(service)?;
        let tools = tokio::time::timeout(RPC_TIMEOUT, async {
            match service.mcp_transport {
                Some(McpTransport::LegacySse) => self.sync_legacy(service, now_ms).await,
                _ => self.sync_http(service, now_ms).await,
            }
        })
        .await
        .map_err(|_| sse::stream_error())??;
        let encoded = serde_json::to_string(&tools)
            .map_err(|_| MastError::Internal("Could not serialize tool catalog".into()))?;
        self.store
            .update_service_discovered_tools(service, Some(&encoded), now_ms)
            .await?;
        Ok(tools)
    }

    pub(super) async fn sync_http(
        &self,
        service: &Service,
        now: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
        let mut transport = Transport {
            endpoint: service_endpoint(service)?,
            upstream_id: None,
            pooled: false,
        };
        let mut req = internal_request(service, Method::POST, now);
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(service, now)
            .await?;
        match self
            .handshake(Caller::Sync(service), &transport, &auth, now)
            .await?
        {
            Handshake::Ready {
                upstream_id,
                protocol,
            } => {
                transport.upstream_id = upstream_id;
                req.headers.insert(PROTOCOL_HEADER, protocol);
            }
            Handshake::Refused(StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND)
                if matches!(service.mcp_transport, None | Some(McpTransport::Auto)) =>
            {
                return self.sync_legacy(service, now).await;
            }
            Handshake::Refused(_) => return Err(upstream("Upstream MCP initialization failed")),
        }
        let mut catalog = Catalog::default();
        loop {
            req.body = catalog.request().to_string().into();
            let response = self
                .send(&req, Caller::Sync(service), &transport, &auth)
                .await?;
            if !response.status().is_success() {
                return Err(upstream("Upstream tools/list failed"));
            }
            let value = sse::matching_result(response, &json!(2)).await?;
            if catalog.append(value)? {
                if transport.upstream_id.is_some() {
                    req.method = Method::DELETE;
                    let _ = self
                        .send(&req, Caller::Sync(service), &transport, &auth)
                        .await;
                }
                return Ok(catalog.tools);
            }
        }
    }

    pub(crate) async fn bundle_catalog(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
        let tools = cached_tools(service)?;
        if !tools.is_empty() || !self.keyring.is_unlocked(&service.vault_id) {
            return Ok(tools);
        }
        match self.sync_service_tools(service, now_ms).await {
            // Another request filled the cache first. Its result is at least as recent.
            Err(MastError::Conflict(_)) => match self.store.get_service_by_id(&service.id).await? {
                Some(current) if current.upstream_url == service.upstream_url => {
                    cached_tools(&current)
                }
                _ => Ok(Vec::new()),
            },
            Err(MastError::VaultLocked(_)) => Ok(Vec::new()),
            result => result,
        }
    }

    /// Forwards `resources/list`, `resources/templates/list` or `prompts/list`.
    /// An upstream JSON-RPC method-not-found becomes a clean empty catalog so
    /// clients that probe every capability on connect keep working.
    pub(super) async fn forward_catalog(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
        transport: &Transport,
        legacy: bool,
        kind: CatalogKind,
    ) -> MastResult<PostResult> {
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await?;
        let response = self.send_post(req, access, transport, &auth).await?;
        if !response.status().is_success() {
            return Ok(PostResult::Upstream(response));
        }
        if legacy && response.status() == StatusCode::ACCEPTED {
            self.audit(access, req.now_ms, kind.outcome(auth.credential_id, false))
                .await?;
            return Ok(PostResult::Upstream(response));
        }
        let id = rpc.id.expect("catalog methods have a request ID");
        let mut value = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        let unsupported = value["error"]["code"].as_i64() == Some(METHOD_NOT_FOUND);
        if unsupported {
            value = json!({"jsonrpc": "2.0", "id": id, "result": {kind.result_key(): []}});
        } else if value.get("result").is_none() == value.get("error").is_none() {
            return Err(upstream("Invalid upstream catalog response"));
        } else {
            let rules = self.store.list_policy_rules(&access.grant.id).await?;
            filter_catalogs(&mut value, Some(&access.grant), &rules, req.now_ms)?;
        }
        self.audit(
            access,
            req.now_ms,
            kind.outcome(auth.credential_id, unsupported),
        )
        .await?;
        Ok(PostResult::Local(McpHttpResponse::json(&value)))
    }
}

fn cached_tools(service: &Service) -> MastResult<Vec<DiscoveredTool>> {
    service
        .discovered_tools_json
        .as_deref()
        .filter(|catalog| !catalog.trim().is_empty())
        .map(serde_json::from_str)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|_| MastError::Internal("Invalid cached tool catalog".into()))
}

pub(super) fn tool_list(result: &Value) -> MastResult<Vec<DiscoveredTool>> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| upstream("Invalid upstream tool catalog"))?;
    let mut names = HashSet::new();
    tools
        .iter()
        .map(|tool| {
            let name = tool["name"]
                .as_str()
                .filter(|name| !name.is_empty() && names.insert(*name))
                .ok_or_else(|| upstream("Invalid upstream tool name"))?;
            Ok(DiscoveredTool {
                name: name.to_owned(),
                description: tool["description"].as_str().map(str::to_owned),
                input_schema: tool.get("inputSchema").cloned(),
                annotations: tool_annotations(&tool["annotations"]),
            })
        })
        .collect()
}

/// Reads each hint on its own, ignoring anything that is not a boolean. `None` without hints.
fn tool_annotations(raw: &Value) -> Option<ToolAnnotations> {
    let hint = |name: &str| raw.get(name).and_then(Value::as_bool);
    let annotations = ToolAnnotations {
        read_only_hint: hint("readOnlyHint"),
        destructive_hint: hint("destructiveHint"),
        idempotent_hint: hint("idempotentHint"),
        open_world_hint: hint("openWorldHint"),
    };
    (annotations != ToolAnnotations::default()).then_some(annotations)
}

/// Whether a JSON-RPC message is a response that lists tools, resources or prompts.
pub(super) fn has_catalog(value: &Value) -> bool {
    value.get("result").is_some_and(|result| {
        result.get("tools").is_some()
            || CatalogKind::ALL
                .iter()
                .any(|kind| result.get(kind.result_key()).is_some())
    })
}

/// Removes what the Grant denies from every catalog in a JSON-RPC response, whichever one
/// was asked for. Refuses a catalog it cannot read. Without a Grant, nothing remains.
pub(super) fn filter_catalogs(
    value: &mut Value,
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    now: i64,
) -> MastResult<()> {
    if !has_catalog(value) {
        return Ok(());
    }
    if value["result"].get("tools").is_some() {
        filter_tools(value, grant, rules, now)?;
    }
    let args = json!({});
    for kind in CatalogKind::ALL {
        let items = match value["result"].get_mut(kind.result_key()) {
            // Some servers write an empty list as `null`.
            None | Some(Value::Null) => continue,
            Some(items) => items
                .as_array_mut()
                .ok_or_else(|| upstream("Invalid upstream catalog response"))?,
        };
        items.retain(|item| {
            kind.capability(item).is_some_and(|capability| {
                !matches!(
                    evaluate_policy(PolicyInput {
                        grant,
                        rules,
                        active_lease: None,
                        capability: &capability,
                        args: &args,
                        now_ms: now,
                    }),
                    PolicyDecision::Deny { .. }
                )
            })
        });
    }
    Ok(())
}

fn filter_tools(
    value: &mut Value,
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    now: i64,
) -> MastResult<()> {
    let tools = tool_list(&value["result"])?;
    let filtered: HashMap<_, _> = filter_tools_for_grant(&tools, grant, rules, now)
        .into_iter()
        .map(|tool| (tool.name, tool.description))
        .collect();
    let raw = value["result"]["tools"]
        .as_array_mut()
        .expect("validated upstream tool catalog");
    // Retain MCP fields unknown to the persisted catalog, including annotations
    // and output schemas. The policy filter supplies only visibility and description.
    raw.retain_mut(|tool| {
        let Some(description) = tool["name"]
            .as_str()
            // Never callable, whatever the Policy Rules say (see `inspect_tool`).
            .filter(|name| !is_reserved_tool_name(name))
            .and_then(|name| filtered.get(name))
        else {
            return false;
        };
        if let Some(description) = description {
            tool["description"] = description.clone().into();
        }
        true
    });
    Ok(())
}
