//! MCP protocol version negotiation (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`,
//! `2024-11-05`), Streamable HTTP routing headers (`MCP-Protocol-Version`, `Mcp-Method`,
//! `Mcp-Name`, `Mcp-Param-*`), stateless `server/discover`, and fail-closed sanitization.

use std::collections::{BTreeMap, HashSet};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use http::header::{ALLOW, CONTENT_TYPE, HeaderName};
use http::{HeaderMap, HeaderValue, StatusCode};
use mast_core::{MastError, MastResult};
use serde_json::{Map, Value, json};

use crate::endpoint::upstream;
use crate::gateway::{McpHttpResponse, McpResponseBody, Rpc};

/// Latest official MCP specification version (stateless core + `server/discover` + header routing).
pub const LATEST_MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Latest handshake-based MCP specification version (`initialize` + `notifications/initialized`).
pub const LATEST_HANDSHAKE_PROTOCOL_VERSION: &str = "2025-11-25";

/// All MCP protocol revisions MAST negotiates and bridges across downstream Agents and upstreams.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

/// Handshake-era MCP protocol revisions valid on `initialize` (`<= 2025-11-25`).
pub const SUPPORTED_HANDSHAKE_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub const PROTOCOL_HEADER: &str = "mcp-protocol-version";
pub const METHOD_HEADER: &str = "mcp-method";
pub const NAME_HEADER: &str = "mcp-name";
pub const PARAM_HEADER_PREFIX: &str = "mcp-param-";

pub const META_PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";
pub const META_TASK_KEY: &str = "io.modelcontextprotocol/task";

/// MCP `2026-07-28` JSON-RPC error code when mirrored HTTP headers are missing or disagree with the body.
pub const ERR_HEADER_MISMATCH: i64 = -32020;

/// MCP `2026-07-28` JSON-RPC error code when a required client capability is missing.
pub const ERR_MISSING_REQUIRED_CAPABILITY: i64 = -32021;

/// MCP `2026-07-28` JSON-RPC error code when a client requests an unsupported protocol version.
pub const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// Standard JSON-RPC 2.0 Invalid params error code.
pub const ERR_INVALID_PARAMS: i64 = -32602;

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_SCHEMA_DEPTH: usize = 32;

const BASE64_PREFIX: &str = "=?base64?";
const BASE64_SUFFIX: &str = "?=";

/// Returns the static slice entry if `version` is supported by MAST.
pub fn supported_version(version: &str) -> Option<&'static str> {
    SUPPORTED_MCP_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|candidate| *candidate == version)
}

/// Returns the static slice entry if `version` is a valid handshake-era (`<= 2025-11-25`) version.
pub fn supported_handshake_version(version: &str) -> Option<&'static str> {
    SUPPORTED_HANDSHAKE_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|candidate| *candidate == version)
}

/// Negotiates an `initialize` `protocolVersion`: `initialize` is a handshake-era method only
/// (`<= 2025-11-25`), so unknown or `>= 2026-07-28` versions cap at `2025-11-25`.
pub fn negotiate_initialize_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(supported_handshake_version)
        .unwrap_or(LATEST_HANDSHAKE_PROTOCOL_VERSION)
}

/// Whether a JSON-RPC error code indicates a stateless `2026-07-28` server rejecting a legacy
/// `initialize` handshake (or a legacy server rejecting `server/discover`).
pub const fn is_stateless_rejection_code(code: i64) -> bool {
    matches!(
        code,
        ERR_HEADER_MISMATCH
            | ERR_MISSING_REQUIRED_CAPABILITY
            | ERR_UNSUPPORTED_PROTOCOL_VERSION
            | -32601
    )
}

pub(crate) fn set_protocol_header(headers: &mut HeaderMap, version: &str) {
    if let Ok(val) = HeaderValue::from_str(version) {
        headers.insert(PROTOCOL_HEADER, val);
    }
}

pub(crate) fn strip_routing_and_param_headers(headers: &mut HeaderMap) {
    headers.remove(METHOD_HEADER);
    headers.remove(NAME_HEADER);
    let param_names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(PARAM_HEADER_PREFIX))
        .cloned()
        .collect();
    for name in param_names {
        headers.remove(name);
    }
}

pub(crate) fn method_not_allowed_response(allow: &'static str, message: &str) -> McpHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ALLOW, HeaderValue::from_static(allow));
    let error = json!({
        "error": {
            "code": "internal_error",
            "message": message,
            "details": {},
        }
    });
    McpHttpResponse {
        status: StatusCode::METHOD_NOT_ALLOWED,
        headers,
        body: McpResponseBody::Bytes(error.to_string().into()),
    }
}

pub(crate) fn bad_request_rpc_error(
    id: Option<&Value>,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> McpHttpResponse {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(data) = data {
        err["data"] = data;
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "error": err,
    });
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    McpHttpResponse {
        status: StatusCode::BAD_REQUEST,
        headers,
        body: McpResponseBody::Bytes(body.to_string().into()),
    }
}

pub(crate) fn unsupported_version_response(id: Option<&Value>, requested: &str) -> McpHttpResponse {
    bad_request_rpc_error(
        id,
        ERR_UNSUPPORTED_PROTOCOL_VERSION,
        "Unsupported protocol version",
        Some(json!({
            "supported": SUPPORTED_MCP_PROTOCOL_VERSIONS,
            "requested": requested,
        })),
    )
}

fn is_valid_version_token(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validates an `x-mcp-header` suffix (`<Name>` in `Mcp-Param-<Name>`): non-empty RFC 9110 ASCII
/// token characters only, bounded length, no reserved/auth/control header names, and valid `HeaderName`.
pub fn is_safe_mcp_param_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > 64 || !suffix.bytes().all(is_tchar) {
        return false;
    }
    let lower = suffix.to_ascii_lowercase();
    if lower.starts_with("mcp-")
        || matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "host"
                | "connection"
                | "transfer-encoding"
                | "content-length"
                | "content-type"
                | "content-encoding"
                | "accept"
                | "accept-encoding"
                | "upgrade"
                | "te"
                | "trailer"
                | "keep-alive"
                | "expect"
        )
    {
        return false;
    }
    let full = format!("Mcp-Param-{suffix}");
    HeaderName::from_bytes(full.as_bytes()).is_ok()
}

fn parse_single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
    id: Option<&Value>,
    label: &str,
) -> Result<Option<&'a str>, McpHttpResponse> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            &format!("Duplicate {label} header"),
            None,
        ));
    }
    let Ok(text) = first.to_str() else {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            &format!("Invalid {label} header"),
            None,
        ));
    };
    Ok(Some(text))
}

/// Validates syntactic well-formedness of any `Mcp-Param-*` headers present on a request.
fn parse_incoming_mcp_param_headers(
    headers: &HeaderMap,
    id: Option<&Value>,
) -> Result<BTreeMap<String, String>, McpHttpResponse> {
    let mut out = BTreeMap::new();
    for name in headers.keys() {
        let Some(suffix) = name.as_str().strip_prefix(PARAM_HEADER_PREFIX) else {
            continue;
        };
        if !is_safe_mcp_param_suffix(suffix) {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Invalid Mcp-Param header name",
                None,
            ));
        }
        let Some(raw) = parse_single_header(headers, name.as_str(), id, "Mcp-Param")? else {
            continue;
        };
        let Some(decoded) = decode_mcp_name(raw) else {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Invalid Mcp-Param header encoding",
                None,
            ));
        };
        out.insert(suffix.to_ascii_lowercase(), decoded);
    }
    Ok(out)
}

/// Validates `MCP-Protocol-Version` (and forbids `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*`) on `GET` and `DELETE`.
pub(crate) fn validate_non_post_headers(
    headers: &HeaderMap,
) -> Result<Option<&'static str>, McpHttpResponse> {
    if headers.contains_key(METHOD_HEADER)
        || headers.contains_key(NAME_HEADER)
        || headers
            .keys()
            .any(|name| name.as_str().starts_with(PARAM_HEADER_PREFIX))
    {
        return Err(bad_request_rpc_error(
            None,
            ERR_HEADER_MISMATCH,
            "Mcp-Method, Mcp-Name, and Mcp-Param-* headers are valid only on POST requests",
            None,
        ));
    }
    let Some(raw) = parse_single_header(headers, PROTOCOL_HEADER, None, "MCP-Protocol-Version")?
    else {
        return Ok(None);
    };
    if !is_valid_version_token(raw) {
        return Err(bad_request_rpc_error(
            None,
            ERR_HEADER_MISMATCH,
            "Invalid MCP-Protocol-Version header",
            None,
        ));
    }
    supported_version(raw)
        .map(Some)
        .ok_or_else(|| unsupported_version_response(None, raw))
}

/// Validates `MCP-Protocol-Version`, `params._meta["io.modelcontextprotocol/protocolVersion"]`,
/// `params._meta["io.modelcontextprotocol/clientCapabilities"]`, `Mcp-Method`, `Mcp-Name`, and
/// `Mcp-Param-*` syntax on a JSON-RPC `POST`.
///
/// When the effective version is `2026-07-28`:
/// - `MCP-Protocol-Version`, `Mcp-Method`, and (on `tools/call`, `prompts/get`, `resources/read`)
///   `Mcp-Name` are strictly required (`-32020`).
/// - Matching `params._meta["io.modelcontextprotocol/protocolVersion"]` and an object-valued
///   `params._meta["io.modelcontextprotocol/clientCapabilities"]` are strictly required (`-32602`).
pub(crate) fn validate_post_protocol(
    headers: &HeaderMap,
    rpc: &Rpc<'_>,
) -> Result<Option<&'static str>, McpHttpResponse> {
    let id = rpc.id();
    let header_ver = parse_single_header(headers, PROTOCOL_HEADER, id, "MCP-Protocol-Version")?;
    if let Some(raw) = header_ver
        && !is_valid_version_token(raw)
    {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            "Invalid MCP-Protocol-Version header",
            None,
        ));
    }

    let raw_meta = rpc
        .value()
        .get("params")
        .and_then(Value::as_object)
        .and_then(|p| p.get("_meta"));
    let meta_obj = match raw_meta {
        None => None,
        Some(Value::Object(meta)) => Some(meta),
        Some(_) => {
            return Err(bad_request_rpc_error(
                id,
                ERR_INVALID_PARAMS,
                "MCP params._meta must be an object",
                None,
            ));
        }
    };
    let meta_ver = match meta_obj.and_then(|meta| meta.get(META_PROTOCOL_VERSION_KEY)) {
        None => None,
        Some(Value::String(ver)) if is_valid_version_token(ver) => Some(ver.as_str()),
        Some(_) => {
            return Err(bad_request_rpc_error(
                id,
                ERR_INVALID_PARAMS,
                "Invalid _meta protocolVersion",
                None,
            ));
        }
    };

    if let (Some(hv), Some(mv)) = (header_ver, meta_ver)
        && hv != mv
    {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            "MCP-Protocol-Version header does not match _meta protocolVersion",
            None,
        ));
    }

    let method_hdr = parse_single_header(headers, METHOD_HEADER, id, "Mcp-Method")?;
    if let Some(mh) = method_hdr
        && mh != rpc.method
    {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            "Mcp-Method header does not match JSON-RPC method",
            None,
        ));
    }

    let name_hdr = parse_single_header(headers, NAME_HEADER, id, "Mcp-Name")?;
    if let Some(nh) = name_hdr {
        let Some(decoded) = decode_mcp_name(nh) else {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Invalid Mcp-Name header encoding",
                None,
            ));
        };
        let expected = expected_target_name(rpc.value(), rpc.method);
        if expected != Some(decoded.as_str()) {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Mcp-Name header does not match request target",
                None,
            ));
        }
    }

    let incoming_params = parse_incoming_mcp_param_headers(headers, id)?;
    if !incoming_params.is_empty() && rpc.method != "tools/call" {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            "Mcp-Param-* headers are valid only on tools/call",
            None,
        ));
    }

    let declared = meta_ver.or(header_ver);
    if rpc.method == "initialize" {
        let init_ver = rpc
            .value()
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        if let (Some(decl), Some(iv)) = (declared, init_ver)
            && decl != iv
        {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "MCP-Protocol-Version does not match initialize protocolVersion",
                None,
            ));
        }
        // `initialize` is a handshake-era method (`<= 2025-11-25`).
        return Ok(Some(negotiate_initialize_version(init_ver.or(declared))));
    }

    let effective = match declared {
        None => None,
        Some(ver) => {
            Some(supported_version(ver).ok_or_else(|| unsupported_version_response(id, ver))?)
        }
    };

    if effective == Some(LATEST_MCP_PROTOCOL_VERSION) {
        if header_ver != Some(LATEST_MCP_PROTOCOL_VERSION) {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Missing required MCP-Protocol-Version header",
                None,
            ));
        }
        if method_hdr.is_none() {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Missing required Mcp-Method header",
                None,
            ));
        }
        if matches!(rpc.method, "tools/call" | "prompts/get" | "resources/read")
            && (name_hdr.is_none() || expected_target_name(rpc.value(), rpc.method).is_none())
        {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Missing required Mcp-Name header",
                None,
            ));
        }
        if meta_ver != Some(LATEST_MCP_PROTOCOL_VERSION) {
            return Err(bad_request_rpc_error(
                id,
                ERR_INVALID_PARAMS,
                "Missing required _meta protocolVersion",
                None,
            ));
        }
        let has_client_caps_obj = meta_obj
            .and_then(|meta| meta.get(META_CLIENT_CAPABILITIES_KEY))
            .is_some_and(Value::is_object);
        if !has_client_caps_obj {
            return Err(bad_request_rpc_error(
                id,
                ERR_INVALID_PARAMS,
                "Missing required _meta clientCapabilities object",
                None,
            ));
        }
    }

    Ok(effective)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum McpHeaderPrimitive {
    String,
    Boolean,
    Integer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct McpHeaderBinding {
    lower_suffix: String,
    header_name: HeaderName,
    path: Vec<String>,
    kind: McpHeaderPrimitive,
    nullable: bool,
    required_from_root: bool,
}

fn parse_header_primitive_type(
    type_val: Option<&Value>,
) -> Result<(McpHeaderPrimitive, bool), &'static str> {
    let parse_one = |s: &str| match s {
        "string" => Some(McpHeaderPrimitive::String),
        "boolean" => Some(McpHeaderPrimitive::Boolean),
        "integer" => Some(McpHeaderPrimitive::Integer),
        _ => None,
    };
    match type_val {
        Some(Value::String(s)) => parse_one(s)
            .map(|k| (k, false))
            .ok_or("x-mcp-header requires string, boolean, or integer type"),
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let mut nullable = false;
            let mut found: Option<McpHeaderPrimitive> = None;
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("Invalid x-mcp-header type array");
                };
                if s == "null" {
                    nullable = true;
                    continue;
                }
                let Some(prim) = parse_one(s) else {
                    return Err("x-mcp-header requires string, boolean, or integer type");
                };
                if found.replace(prim).is_some_and(|prev| prev != prim) {
                    return Err("Ambiguous x-mcp-header type union");
                }
            }
            found
                .map(|k| (k, nullable))
                .ok_or("x-mcp-header requires string, boolean, or integer type")
        }
        _ => Err("x-mcp-header requires string, boolean, or integer type"),
    }
}

fn schema_allows_object_properties(type_val: Option<&Value>) -> bool {
    match type_val {
        None => true,
        Some(Value::String(s)) => s == "object",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("object")),
        _ => false,
    }
}

fn contains_any_x_mcp_header(node: &Value, depth: usize) -> Result<bool, &'static str> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("x-mcp-header schema exceeds maximum nesting depth");
    }
    match node {
        Value::Object(obj) => {
            if obj.contains_key("x-mcp-header") {
                return Ok(true);
            }
            for child in obj.values() {
                if contains_any_x_mcp_header(child, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Array(arr) => {
            for child in arr {
                if contains_any_x_mcp_header(child, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn collect_mcp_header_bindings(
    node: &Map<String, Value>,
    path: &[String],
    parent_required: bool,
    depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<McpHeaderBinding>,
) -> Result<(), &'static str> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("x-mcp-header schema exceeds maximum nesting depth");
    }
    for array_key in ["items", "prefixItems"] {
        if let Some(items) = node.get(array_key)
            && contains_any_x_mcp_header(items, depth + 1)?
        {
            return Err("x-mcp-header cannot appear inside array items");
        }
    }
    let req_set: HashSet<&str> = node
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let Some(props) = node.get("properties").and_then(Value::as_object) else {
        return Ok(());
    };
    for (prop_name, prop_schema) in props {
        let Some(prop_obj) = prop_schema.as_object() else {
            continue;
        };
        let prop_required = parent_required && req_set.contains(prop_name.as_str());
        let mut child_path = path.to_vec();
        child_path.push(prop_name.clone());

        if let Some(raw_header) = prop_obj.get("x-mcp-header") {
            let Some(suffix) = raw_header.as_str() else {
                return Err("Invalid x-mcp-header annotation");
            };
            if !is_safe_mcp_param_suffix(suffix) {
                return Err("Invalid or reserved x-mcp-header name");
            }
            if prop_obj.contains_key("properties")
                || prop_obj.contains_key("items")
                || prop_obj.contains_key("prefixItems")
            {
                return Err("x-mcp-header must annotate a primitive leaf property");
            }
            let (kind, nullable) = parse_header_primitive_type(prop_obj.get("type"))?;
            let lower = suffix.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                return Err("Duplicate x-mcp-header name in tool inputSchema");
            }
            let full = format!("Mcp-Param-{suffix}");
            let hdr_name =
                HeaderName::from_bytes(full.as_bytes()).map_err(|_| "Invalid x-mcp-header name")?;
            out.push(McpHeaderBinding {
                lower_suffix: lower,
                header_name: hdr_name,
                path: child_path,
                kind,
                nullable,
                required_from_root: prop_required,
            });
            continue;
        }

        for array_key in ["items", "prefixItems"] {
            if let Some(items) = prop_obj.get(array_key)
                && contains_any_x_mcp_header(items, depth + 1)?
            {
                return Err("x-mcp-header cannot appear inside array items");
            }
        }
        if prop_obj.contains_key("properties") {
            if !schema_allows_object_properties(prop_obj.get("type")) {
                if contains_any_x_mcp_header(prop_schema, depth + 1)? {
                    return Err("Nested x-mcp-header requires an object container property");
                }
                continue;
            }
            collect_mcp_header_bindings(
                prop_obj,
                &child_path,
                prop_required,
                depth + 1,
                seen,
                out,
            )?;
        }
    }
    Ok(())
}

/// Recursively extracts and validates all `x-mcp-header` bindings from a tool's `inputSchema`.
/// Fails closed if any `x-mcp-header` uses an invalid/reserved suffix, a non-primitive or floating
/// `number` type, or case-insensitively collides with another binding in the same tool schema.
fn parse_mcp_header_bindings(input_schema: &Value) -> Result<Vec<McpHeaderBinding>, &'static str> {
    let Some(root) = input_schema.as_object() else {
        return Ok(Vec::new());
    };
    if root.contains_key("x-mcp-header") {
        return Err("x-mcp-header cannot appear on the root tool inputSchema");
    }
    let mut seen = HashSet::new();
    let mut bindings = Vec::new();
    collect_mcp_header_bindings(root, &[], true, 0, &mut seen, &mut bindings)?;
    bindings.sort_by(|a, b| a.lower_suffix.cmp(&b.lower_suffix));
    Ok(bindings)
}

/// Returns `false` when a tool's `inputSchema` contains a malformed `x-mcp-header` definition
/// (such as `type: "number"`, `type: "object"`, an invalid/reserved header suffix, or a
/// case-insensitive duplicate), so `tools/list` excludes the malformed tool definition.
pub fn has_valid_mcp_header_schema(input_schema: Option<&Value>) -> bool {
    input_schema.is_none_or(|schema| parse_mcp_header_bindings(schema).is_ok())
}

enum HeaderArgState {
    Absent,
    Present(String),
    InvalidType,
}

fn lookup_header_arg(arguments: Option<&Value>, binding: &McpHeaderBinding) -> HeaderArgState {
    let Some(mut cur) = arguments else {
        return HeaderArgState::Absent;
    };
    if cur.is_null() {
        return HeaderArgState::Absent;
    }
    for (idx, seg) in binding.path.iter().enumerate() {
        let is_last = idx + 1 == binding.path.len();
        let Some(obj) = cur.as_object() else {
            return HeaderArgState::InvalidType;
        };
        let Some(next) = obj.get(seg) else {
            return HeaderArgState::Absent;
        };
        if !is_last {
            if next.is_null() {
                return HeaderArgState::Absent;
            }
            cur = next;
            continue;
        }
        if next.is_null() {
            return if binding.nullable {
                HeaderArgState::Absent
            } else {
                HeaderArgState::InvalidType
            };
        }
        return match binding.kind {
            McpHeaderPrimitive::String => match next.as_str() {
                Some(s) => HeaderArgState::Present(s.to_owned()),
                None => HeaderArgState::InvalidType,
            },
            McpHeaderPrimitive::Boolean => match next.as_bool() {
                Some(b) => HeaderArgState::Present(if b { "true" } else { "false" }.to_owned()),
                None => HeaderArgState::InvalidType,
            },
            McpHeaderPrimitive::Integer => match next.as_i64() {
                Some(n) if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) => {
                    HeaderArgState::Present(n.to_string())
                }
                _ => HeaderArgState::InvalidType,
            },
        };
    }
    HeaderArgState::Absent
}

/// Derives outbound `Mcp-Param-<Name>` headers from a tool's cached `inputSchema` and the
/// inspected `tools/call` `arguments` object (supporting nested object paths and strict
/// `string`/`boolean`/safe-`integer` primitives).
pub fn derive_mcp_param_headers(
    input_schema: &Value,
    arguments: &Value,
) -> Vec<(HeaderName, HeaderValue)> {
    let Ok(bindings) = parse_mcp_header_bindings(input_schema) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for binding in bindings {
        if let HeaderArgState::Present(val) = lookup_header_arg(Some(arguments), &binding) {
            out.push((binding.header_name, encode_mcp_name(&val)));
        }
    }
    out
}

/// Validates incoming `Mcp-Param-*` headers on `tools/call` against the cached tool `inputSchema`
/// and inspected `arguments`:
/// - On `2026-07-28` ingress, every present (or root-required) `x-mcp-header`-bound argument MUST
///   have a matching `Mcp-Param-<Name>` header (`-32020` when missing or mismatched).
/// - On all versions, any supplied `Mcp-Param-*` header must correspond to a declared binding and
///   match the inspected argument value (`-32020` on undeclared, omitted-arg, or mismatched values).
pub(crate) fn validate_incoming_mcp_param_headers(
    headers: &HeaderMap,
    input_schema: Option<&Value>,
    rpc: &Rpc<'_>,
    effective_ver: Option<&str>,
) -> Result<(), McpHttpResponse> {
    let id = rpc.id();
    let incoming = parse_incoming_mcp_param_headers(headers, id)?;
    let is_modern = effective_ver == Some(LATEST_MCP_PROTOCOL_VERSION);
    let Some(schema) = input_schema else {
        return Ok(());
    };
    let bindings = parse_mcp_header_bindings(schema)
        .map_err(|msg| bad_request_rpc_error(id, ERR_INVALID_PARAMS, msg, None))?;
    let args = rpc.value().get("params").and_then(|p| p.get("arguments"));
    let mut declared_lowers = HashSet::with_capacity(bindings.len());

    for binding in &bindings {
        declared_lowers.insert(binding.lower_suffix.as_str());
        let supplied = incoming.get(&binding.lower_suffix);
        match lookup_header_arg(args, binding) {
            HeaderArgState::Present(expected) => {
                if is_modern && supplied.is_none() {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_HEADER_MISMATCH,
                        "Missing required Mcp-Param header for tools/call argument",
                        None,
                    ));
                }
                if let Some(actual) = supplied
                    && actual != &expected
                {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_HEADER_MISMATCH,
                        "Mcp-Param header does not match tools/call argument",
                        None,
                    ));
                }
            }
            HeaderArgState::Absent => {
                if supplied.is_some() {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_HEADER_MISMATCH,
                        "Mcp-Param header supplied for omitted tools/call argument",
                        None,
                    ));
                }
                if is_modern && binding.required_from_root {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_HEADER_MISMATCH,
                        "Missing required Mcp-Param header",
                        None,
                    ));
                }
            }
            HeaderArgState::InvalidType => {
                if supplied.is_some() {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_HEADER_MISMATCH,
                        "Mcp-Param header does not match tools/call argument",
                        None,
                    ));
                }
                if is_modern {
                    return Err(bad_request_rpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "Invalid argument value for x-mcp-header parameter",
                        None,
                    ));
                }
            }
        }
    }

    for lower_suffix in incoming.keys() {
        if !declared_lowers.contains(lower_suffix.as_str()) {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Undeclared Mcp-Param header for tool schema",
                None,
            ));
        }
    }
    Ok(())
}

/// Target entity mirrored in `Mcp-Name` under MCP `2026-07-28` (SEP-2243).
pub fn expected_target_name<'a>(value: &'a Value, method: &str) -> Option<&'a str> {
    let params = value.get("params")?.as_object()?;
    match method {
        "tools/call" | "prompts/get" => params.get("name")?.as_str().filter(|s| !s.is_empty()),
        "resources/read" => params.get("uri")?.as_str().filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Encodes a tool/prompt name, resource URI, or `Mcp-Param-*` scalar value for HTTP headers.
/// Non-ASCII values, control characters, surrounding whitespace, and literal `=?base64?...?=`
/// strings use the MCP `2026-07-28` `=?base64?<utf8>?=` sentinel framing.
pub fn encode_mcp_name(name: &str) -> HeaderValue {
    let needs_base64 = name.is_empty()
        || name.trim_matches([' ', '\t']) != name
        || (name.starts_with(BASE64_PREFIX) && name.ends_with(BASE64_SUFFIX))
        || !name.bytes().all(|b| matches!(b, 0x20..=0x7E));
    if !needs_base64 && let Ok(val) = HeaderValue::from_str(name) {
        return val;
    }
    let encoded = format!(
        "{BASE64_PREFIX}{}{BASE64_SUFFIX}",
        BASE64_STANDARD.encode(name.as_bytes())
    );
    HeaderValue::from_str(&encoded).expect("base64 sentinel is valid ASCII HeaderValue")
}

/// Decodes an `Mcp-Name` or `Mcp-Param-*` HTTP header value (`=?base64?...?=` or plain printable ASCII).
pub fn decode_mcp_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.trim_matches([' ', '\t']) != raw {
        return None;
    }
    if let Some(inner) = raw
        .strip_prefix(BASE64_PREFIX)
        .and_then(|rest| rest.strip_suffix(BASE64_SUFFIX))
    {
        if inner.is_empty() {
            return Some(String::new());
        }
        let bytes = BASE64_STANDARD.decode(inner).ok()?;
        return String::from_utf8(bytes).ok();
    }
    raw.bytes()
        .all(|b| matches!(b, 0x20..=0x7E))
        .then(|| raw.to_owned())
}

/// Fails closed on unbrokered capability extensions (`task`, MRTR `inputResponses`, `requestState`)
/// that carry inputs outside `params.arguments`, and resets client capability advertisements
/// (`sampling`, `elicitation`, `roots`, `tasks`) to `{}` before forwarding upstream.
pub(crate) fn sanitize_downstream_request(value: &mut Value) -> MastResult<()> {
    let Some(obj) = value.as_object_mut() else {
        return Ok(());
    };
    let is_init = obj.get("method").and_then(Value::as_str) == Some("initialize");
    if let Some(params) = obj.get_mut("params").and_then(Value::as_object_mut) {
        if params.contains_key("task")
            || params.contains_key("inputResponses")
            || params.contains_key("requestState")
        {
            return Err(MastError::Forbidden(
                "Unsupported MCP capability parameter".into(),
            ));
        }
        if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
            if meta.contains_key(META_TASK_KEY) {
                return Err(MastError::Forbidden(
                    "Unsupported MCP task capability".into(),
                ));
            }
            if meta.contains_key(META_CLIENT_CAPABILITIES_KEY) {
                meta.insert(META_CLIENT_CAPABILITIES_KEY.into(), json!({}));
            }
        }
        if is_init && params.contains_key("capabilities") {
            params.insert("capabilities".into(), json!({}));
        }
    }
    Ok(())
}

/// Builds a pure handshake-era (`<= 2025-11-25`) `initialize` JSON-RPC body with `protocolVersion`
/// capped at `target_version`, `capabilities: {}`, and `2026-07-28` `_meta` keys removed.
pub(crate) fn prepare_upstream_initialize_body(value: &Value, target_version: &str) -> Vec<u8> {
    let mut out = value.clone();
    if let Some(obj) = out.as_object_mut() {
        let params = obj
            .entry("params")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(params_obj) = params.as_object_mut() {
            params_obj.insert(
                "protocolVersion".into(),
                Value::String(target_version.to_owned()),
            );
            params_obj.insert("capabilities".into(), json!({}));
            if let Some(meta) = params_obj.get_mut("_meta").and_then(Value::as_object_mut) {
                meta.remove(META_PROTOCOL_VERSION_KEY);
                meta.remove(META_CLIENT_CAPABILITIES_KEY);
                if meta.is_empty() {
                    params_obj.remove("_meta");
                }
            }
        }
    }
    serde_json::to_vec(&out).unwrap_or_default()
}

/// Rewrites `params._meta` for an outbound upstream request so stateless `2026-07-28` upstreams
/// always receive both `io.modelcontextprotocol/protocolVersion` and
/// `io.modelcontextprotocol/clientCapabilities: {}`, and legacy `<= 2025-11-25` upstreams do not
/// see `2026-07-28` metadata keys.
pub(crate) fn adapt_body_for_upstream_version(
    raw_body: &[u8],
    upstream_version: Option<&str>,
) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(raw_body).ok()?;
    let obj = value.as_object_mut()?;
    if upstream_version == Some(LATEST_MCP_PROTOCOL_VERSION) {
        let params = obj
            .entry("params")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()?;
        let meta = params
            .entry("_meta")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()?;
        meta.insert(
            META_PROTOCOL_VERSION_KEY.into(),
            Value::String(LATEST_MCP_PROTOCOL_VERSION.into()),
        );
        meta.insert(META_CLIENT_CAPABILITIES_KEY.into(), json!({}));
        return serde_json::to_vec(&value).ok();
    }
    // Downgrading to a legacy `<= 2025-11-25` upstream: strip `2026-07-28` `_meta` keys.
    if let Some(params) = obj.get_mut("params").and_then(Value::as_object_mut)
        && let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut)
    {
        let removed_ver = meta.remove(META_PROTOCOL_VERSION_KEY).is_some();
        let removed_caps = meta.remove(META_CLIENT_CAPABILITIES_KEY).is_some();
        if removed_ver || removed_caps {
            if meta.is_empty() {
                params.remove("_meta");
            }
            return serde_json::to_vec(&value).ok();
        }
    }
    None
}

/// Sanitizes an upstream JSON-RPC response or SSE message:
/// - Rejects JSON-RPC batch arrays.
/// - Exempts upstream `ping` keep-alive requests while blocking all unbrokered server-to-client
///   requests (`elicitation/create`, `sampling/createMessage`, `roots/list`, etc.) fail-closed.
/// - Rejects `resultType != "complete"` (including `input_required` Multi Round-Trip elicitation)
///   fail-closed.
/// - Stamps `resultType: "complete"` on `2026-07-28` replies, and forces `cacheScope: "private"`
///   and `ttlMs: 0` on list/read/discover results (never passing `cacheScope: "public"` or
///   non-zero `ttlMs` across policy-filtered catalogs or reads).
pub(crate) fn sanitize_upstream_rpc_message(
    value: &mut Value,
    method_hint: Option<&str>,
    reply_version: Option<&str>,
) -> MastResult<()> {
    if value.is_array() {
        return Err(upstream("Batched upstream MCP messages are unsupported"));
    }
    if value.get("method").is_some() && value.get("id").is_some() {
        if value.get("method").and_then(Value::as_str) == Some("ping") {
            return Ok(());
        }
        return Err(upstream(
            "Unsupported upstream MCP server-to-client request",
        ));
    }
    if let Some(result) = value.get_mut("result") {
        let Some(obj) = result.as_object_mut() else {
            return Err(upstream("Invalid upstream MCP result"));
        };
        if let Some(rt) = obj.get("resultType")
            && rt.as_str() != Some("complete")
        {
            return Err(upstream(
                "Upstream MCP server requested unsupported input_required elicitation",
            ));
        }
        let is_list_or_read = matches!(
            method_hint,
            Some(
                "server/discover"
                    | "tools/list"
                    | "resources/list"
                    | "resources/templates/list"
                    | "prompts/list"
                    | "resources/read"
            )
        ) || obj.contains_key("tools")
            || obj.contains_key("resources")
            || obj.contains_key("resourceTemplates")
            || obj.contains_key("prompts")
            || obj.contains_key("contents")
            || obj.contains_key("supportedVersions");
        if reply_version == Some(LATEST_MCP_PROTOCOL_VERSION) {
            obj.insert("resultType".into(), Value::String("complete".into()));
            if is_list_or_read || obj.contains_key("cacheScope") || obj.contains_key("ttlMs") {
                obj.insert("cacheScope".into(), Value::String("private".into()));
                obj.insert("ttlMs".into(), json!(0));
            }
        } else if obj.contains_key("cacheScope") || obj.contains_key("ttlMs") {
            obj.insert("cacheScope".into(), Value::String("private".into()));
            obj.insert("ttlMs".into(), json!(0));
        }
    }
    Ok(())
}

/// Sanitizes and stamps required `2026-07-28` fields (`resultType: "complete"`, plus
/// `cacheScope: "private"` and `ttlMs: 0` on list/read/discover results) onto a JSON-RPC response,
/// propagating fail-closed errors if an upstream-derived body carries `input_required` or
/// unsupported server-to-client requests.
pub(crate) fn finalize_local_rpc_response(
    response: &mut McpHttpResponse,
    method: &str,
    reply_version: Option<&str>,
) -> MastResult<()> {
    let McpResponseBody::Bytes(bytes) = &response.body else {
        return Ok(());
    };
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let mut value: Value = serde_json::from_slice(bytes)
        .map_err(|_| upstream("Invalid upstream JSON-RPC response"))?;
    sanitize_upstream_rpc_message(&mut value, Some(method), reply_version)?;
    response.body = McpResponseBody::Bytes(value.to_string().into());
    Ok(())
}

/// Filters advertised server capabilities to only the capabilities MAST safely brokers.
pub(crate) fn sanitize_server_capabilities(raw: Option<&Value>, allow_catalogs: bool) -> Value {
    let mut out = Map::new();
    if let Some(caps) = raw.and_then(Value::as_object) {
        if let Some(tools) = caps.get("tools").filter(|v| v.is_object()) {
            out.insert("tools".into(), tools.clone());
        }
        if allow_catalogs {
            if let Some(resources) = caps.get("resources").filter(|v| v.is_object()) {
                out.insert("resources".into(), resources.clone());
            }
            if let Some(prompts) = caps.get("prompts").filter(|v| v.is_object()) {
                out.insert("prompts".into(), prompts.clone());
            }
        }
    }
    if out.is_empty() {
        out.insert("tools".into(), json!({}));
        if allow_catalogs {
            out.insert("resources".into(), json!({}));
            out.insert("prompts".into(), json!({}));
        }
    }
    Value::Object(out)
}

/// Builds a `server/discover` (`2026-07-28` `DiscoverResult`) payload with `resultType: "complete"`,
/// `cacheScope: "private"`, and `ttlMs: 0` so per-Agent policy filtering is never shared or
/// stale-cached across Agents.
pub(crate) fn discover_result(
    server_name: &str,
    upstream_result: Option<&Value>,
    allow_catalogs: bool,
) -> Value {
    let capabilities = sanitize_server_capabilities(
        upstream_result.and_then(|r| r.get("capabilities")),
        allow_catalogs,
    );
    let server_info = upstream_result
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.get(META_SERVER_INFO_KEY))
        .filter(|v| v.is_object())
        .cloned()
        .or_else(|| {
            upstream_result
                .and_then(|r| r.get("serverInfo"))
                .filter(|v| v.is_object())
                .cloned()
        })
        .unwrap_or_else(|| {
            json!({
                "name": server_name,
                "version": env!("CARGO_PKG_VERSION"),
            })
        });
    let mut result = json!({
        "resultType": "complete",
        "supportedVersions": SUPPORTED_MCP_PROTOCOL_VERSIONS,
        "capabilities": capabilities,
        "ttlMs": 0,
        "cacheScope": "private",
        "_meta": {
            META_SERVER_INFO_KEY: server_info,
        },
    });
    if let Some(instructions) = upstream_result
        .and_then(|r| r.get("instructions"))
        .and_then(Value::as_str)
    {
        result["instructions"] = Value::String(instructions.to_owned());
    }
    result
}

pub(crate) fn server_discover_request() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": {
                META_PROTOCOL_VERSION_KEY: LATEST_MCP_PROTOCOL_VERSION,
                META_CLIENT_CAPABILITIES_KEY: {},
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_name_round_trips_ascii_and_base64_sentinel_values() {
        for plain in [
            "list_repos",
            "gh__create_issue",
            "https://example.com/res?a=1",
        ] {
            let hdr = encode_mcp_name(plain);
            assert_eq!(hdr.to_str().unwrap(), plain);
            assert_eq!(
                decode_mcp_name(hdr.to_str().unwrap()).as_deref(),
                Some(plain)
            );
        }
        for tricky in [
            "wetter_zürich",
            " leading_space",
            "trailing_space ",
            "=?base64?literal?=",
            "tool\u{200b}zwsp",
        ] {
            let hdr = encode_mcp_name(tricky);
            let wire = hdr.to_str().unwrap();
            assert!(
                wire.starts_with(BASE64_PREFIX) && wire.ends_with(BASE64_SUFFIX),
                "{wire}"
            );
            assert_eq!(decode_mcp_name(wire).as_deref(), Some(tricky));
        }
        assert_eq!(decode_mcp_name("=?base64?***not_base64***?="), None);
        assert_eq!(decode_mcp_name(" padded "), None);
    }

    #[test]
    fn derive_mcp_param_headers_validates_nested_paths_primitives_and_malformed_schemas() {
        let schema = json!({
            "type": "object",
            "properties": {
                "region": { "type": "string", "x-mcp-header": "Region" },
                "loc": {
                    "type": "object",
                    "properties": {
                        "city": { "type": "string", "x-mcp-header": "City" }
                    }
                },
                "options": {
                    "type": "object",
                    "properties": {
                        "count": { "type": "integer", "x-mcp-header": "Count" },
                        "dry": { "type": "boolean", "x-mcp-header": "Dry-Run" }
                    }
                }
            }
        });
        assert!(has_valid_mcp_header_schema(Some(&schema)));
        let args = json!({
            "region": "us-west1",
            "loc": { "city": "Zürich" },
            "options": { "count": 3, "dry": true }
        });
        let derived = derive_mcp_param_headers(&schema, &args);
        let pairs: Vec<(String, String)> = derived
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                (
                    "mcp-param-city".to_owned(),
                    encode_mcp_name("Zürich").to_str().unwrap().to_owned()
                ),
                ("mcp-param-count".to_owned(), "3".to_owned()),
                ("mcp-param-dry-run".to_owned(), "true".to_owned()),
                ("mcp-param-region".to_owned(), "us-west1".to_owned()),
            ]
        );

        // Floating-point numbers on an `integer` header property are never emitted.
        let float_args = json!({
            "region": "us-west1",
            "options": { "count": 3.5 }
        });
        let float_pairs: Vec<String> = derive_mcp_param_headers(&schema, &float_args)
            .into_iter()
            .map(|(k, _)| k.as_str().to_owned())
            .collect();
        assert_eq!(float_pairs, vec!["mcp-param-region".to_owned()]);

        // Malformed `x-mcp-header` schemas (`number` float type, `object` type, bad/reserved suffix,
        // case-insensitive collision, or array items) fail `has_valid_mcp_header_schema`.
        for bad_schema in [
            json!({"type": "object", "properties": {"score": {"type": "number", "x-mcp-header": "Score"}}}),
            json!({"type": "object", "properties": {"nested": {"type": "object", "x-mcp-header": "Nested"}}}),
            json!({"type": "object", "properties": {"bad": {"type": "string", "x-mcp-header": "Bad Header"}}}),
            json!({"type": "object", "properties": {"bad": {"type": "string", "x-mcp-header": "Bad:Header"}}}),
            json!({"type": "object", "properties": {"auth": {"type": "string", "x-mcp-header": "Authorization"}}}),
            json!({"type": "object", "properties": {"mcp": {"type": "string", "x-mcp-header": "Mcp-Name"}}}),
            json!({
                "type": "object",
                "properties": {
                    "a": {"type": "string", "x-mcp-header": "Tenant"},
                    "b": {"type": "string", "x-mcp-header": "tenant"}
                }
            }),
            json!({
                "type": "object",
                "properties": {
                    "arr": {"type": "array", "items": {"type": "string", "x-mcp-header": "Item"}}
                }
            }),
        ] {
            assert!(
                !has_valid_mcp_header_schema(Some(&bad_schema)),
                "{bad_schema}"
            );
            assert!(derive_mcp_param_headers(&bad_schema, &json!({})).is_empty());
        }
    }
}
