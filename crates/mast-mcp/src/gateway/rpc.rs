//! JSON-RPC requests MAST accepts, and the capability each one needs.

use mast_core::*;
use serde_json::{Value, json};

use super::McpHttpResponse;

pub(crate) struct Rpc<'a> {
    pub(super) value: &'a Value,
    pub(super) id: Option<&'a Value>,
    pub(crate) method: &'a str,
}

impl<'a> Rpc<'a> {
    pub(crate) fn parse(value: &'a Value) -> MastResult<Self> {
        let invalid = || MastError::Validation("Invalid MCP JSON-RPC request".into());
        let object = value.as_object().ok_or_else(invalid)?;
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || object.contains_key("result")
            || object.contains_key("error")
        {
            return Err(invalid());
        }
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let id = object.get("id");
        if id.is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64()) {
            return Err(invalid());
        }
        match method {
            "server/discover"
            | "initialize"
            | "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
                if id.is_some() => {}
            "notifications/initialized" if id.is_none() => {}
            "ping" => {}
            _ => return Err(MastError::Forbidden("Unsupported MCP method".into())),
        }
        Ok(Self { value, id, method })
    }

    pub(crate) fn value(&self) -> &'a Value {
        self.value
    }

    pub(crate) fn id(&self) -> Option<&'a Value> {
        self.id
    }

    pub(crate) fn respond(&self, result: Value) -> McpHttpResponse {
        match self.id {
            Some(id) => McpHttpResponse::json(&json!({"jsonrpc":"2.0", "id":id, "result":result})),
            None => McpHttpResponse::accepted(),
        }
    }

    pub(crate) fn refuse(&self, payload: Value) -> McpHttpResponse {
        self.respond(json!({
            "isError": true,
            "structuredContent": payload,
            "content": [{"type": "text", "text": payload.to_string()}],
        }))
    }
}

pub(crate) fn parse_request(body: &[u8]) -> MastResult<Value> {
    serde_json::from_slice(body)
        .map_err(|_| MastError::Validation("Invalid MCP JSON-RPC request body".into()))
}

/// Maps a policy-gated MCP request to its audit event, Policy Rule capability and
/// the arguments evaluated against Policy Rule constraints.
///
/// Resources and prompts use namespaced capabilities (`resource:<uri>`, `prompt:<name>`).
/// Tools whose name starts with one of those prefixes would share a capability with them, so
/// `inspect_tool` refuses to call such tools.
pub(super) fn capability_call(rpc: &Rpc<'_>) -> MastResult<(CapabilityKind, String, Value)> {
    let params = rpc
        .value
        .get("params")
        .and_then(Value::as_object)
        .ok_or_else(|| MastError::Validation(format!("MCP {} params are required", rpc.method)))?;
    let required = |field: &str, what: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| MastError::Validation(format!("MCP {what} is required")))
    };
    let arguments = |what: &str| {
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if args.is_object() {
            Ok(args)
        } else {
            Err(MastError::Validation(format!(
                "MCP {what} arguments must be an object"
            )))
        }
    };
    match rpc.method {
        "tools/call" => Ok((
            CapabilityKind::McpTool,
            required("name", "tool name")?.to_owned(),
            arguments("tool")?,
        )),
        "prompts/get" => Ok((
            CapabilityKind::McpPrompt,
            format!("prompt:{}", required("name", "prompt name")?),
            arguments("prompt")?,
        )),
        "resources/read" => {
            let uri = required("uri", "resource URI")?;
            Ok((
                CapabilityKind::McpResource,
                format!("resource:{uri}"),
                json!({ "uri": uri }),
            ))
        }
        _ => Err(MastError::Internal(
            "Unexpected MCP capability method".into(),
        )),
    }
}
