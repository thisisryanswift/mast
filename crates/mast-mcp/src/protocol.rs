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
/// `Mcp-Method`, `Mcp-Name`, and `Mcp-Param-*` syntax on a JSON-RPC `POST`.
///
/// When the effective version is `2026-07-28`, `MCP-Protocol-Version`, `Mcp-Method`, and (on
/// `tools/call`, `prompts/get`, `resources/read`) `Mcp-Name` are strictly required (`-32020`).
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

    let meta_ver = match rpc
        .value()
        .get("params")
        .and_then(Value::as_object)
        .and_then(|p| p.get("_meta"))
    {
        None | Some(Value::Null) => None,
        Some(Value::Object(meta)) => match meta.get(META_PROTOCOL_VERSION_KEY) {
            None => None,
            Some(Value::String(ver)) if is_valid_version_token(ver) => Some(ver.as_str()),
            Some(_) => {
                return Err(bad_request_rpc_error(
                    id,
                    ERR_HEADER_MISMATCH,
                    "Invalid _meta protocolVersion",
                    None,
                ));
            }
        },
        Some(_) => {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "MCP params._meta must be an object",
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
    }

    Ok(effective)
}

/// Extracts `(lower_header_suffix -> (HeaderName, arg_property_name))` mappings from a tool's
/// `inputSchema` (`x-mcp-header` annotations). Invalid or case-insensitively colliding suffixes
/// are excluded so untrusted schemas cannot inject malformed or ambiguous headers.
fn schema_mcp_header_bindings(input_schema: &Value) -> BTreeMap<String, (HeaderName, String)> {
    let Some(props) = input_schema.get("properties").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    let mut bindings = BTreeMap::new();
    let mut collisions = HashSet::new();
    for (prop_name, prop_schema) in props {
        let Some(suffix) = prop_schema.get("x-mcp-header").and_then(Value::as_str) else {
            continue;
        };
        if !is_safe_mcp_param_suffix(suffix) {
            continue;
        }
        let lower = suffix.to_ascii_lowercase();
        if collisions.contains(&lower) {
            continue;
        }
        let full = format!("Mcp-Param-{suffix}");
        let Ok(hdr_name) = HeaderName::from_bytes(full.as_bytes()) else {
            continue;
        };
        if bindings.contains_key(&lower) {
            bindings.remove(&lower);
            collisions.insert(lower);
            continue;
        }
        bindings.insert(lower, (hdr_name, prop_name.clone()));
    }
    bindings
}

fn scalar_arg_to_header_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// Derives outbound `Mcp-Param-<Name>` headers from a tool's cached `inputSchema` and the
/// inspected `tools/call` `arguments` object.
pub fn derive_mcp_param_headers(
    input_schema: &Value,
    arguments: &Value,
) -> Vec<(HeaderName, HeaderValue)> {
    let Some(args) = arguments.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_lower, (hdr_name, prop_name)) in schema_mcp_header_bindings(input_schema) {
        if let Some(val) = args.get(&prop_name).and_then(scalar_arg_to_header_string) {
            out.push((hdr_name, encode_mcp_name(&val)));
        }
    }
    out
}

/// When a downstream client sends `Mcp-Param-*` headers on `tools/call` and MAST has the tool's
/// cached `inputSchema`, verifies that every supplied `Mcp-Param-*` header matches a declared
/// `x-mcp-header` argument value (`-32020` on mismatch).
pub(crate) fn validate_incoming_mcp_param_headers(
    headers: &HeaderMap,
    input_schema: Option<&Value>,
    rpc: &Rpc<'_>,
) -> Result<(), McpHttpResponse> {
    let id = rpc.id();
    let incoming = parse_incoming_mcp_param_headers(headers, id)?;
    if incoming.is_empty() {
        return Ok(());
    }
    let Some(schema) = input_schema else {
        return Ok(());
    };
    let bindings = schema_mcp_header_bindings(schema);
    let args = rpc
        .value()
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(Value::as_object);
    for (lower_suffix, header_val) in incoming {
        let Some((_hdr_name, prop_name)) = bindings.get(&lower_suffix) else {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Undeclared Mcp-Param header for tool schema",
                None,
            ));
        };
        let expected = args
            .and_then(|a| a.get(prop_name))
            .and_then(scalar_arg_to_header_string);
        if expected.as_deref() != Some(header_val.as_str()) {
            return Err(bad_request_rpc_error(
                id,
                ERR_HEADER_MISMATCH,
                "Mcp-Param header does not match tools/call argument",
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

/// Stamps required `2026-07-28` fields (`resultType: "complete"`, plus `cacheScope: "private"` and
/// `ttlMs: 0` on list/read/discover results) onto a locally constructed JSON-RPC response, and
/// clamps any upstream `cacheScope` / `ttlMs` on all protocol versions.
pub(crate) fn finalize_local_rpc_response(
    response: &mut McpHttpResponse,
    method: &str,
    reply_version: Option<&str>,
) {
    let McpResponseBody::Bytes(bytes) = &response.body else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    if sanitize_upstream_rpc_message(&mut value, Some(method), reply_version).is_ok() {
        response.body = McpResponseBody::Bytes(value.to_string().into());
    }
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
    fn derive_mcp_param_headers_validates_suffixes_and_encodes_primitives() {
        let schema = json!({
            "type": "object",
            "properties": {
                "region": { "type": "string", "x-mcp-header": "Region" },
                "city": { "type": "string", "x-mcp-header": "City" },
                "count": { "type": "integer", "x-mcp-header": "Count" },
                "dry": { "type": "boolean", "x-mcp-header": "Dry-Run" },
                "bad_space": { "type": "string", "x-mcp-header": "Bad Header" },
                "bad_colon": { "type": "string", "x-mcp-header": "Bad:Header" },
                "dup_a": { "type": "string", "x-mcp-header": "Tenant" },
                "dup_b": { "type": "string", "x-mcp-header": "tenant" },
                "nested": { "type": "object", "x-mcp-header": "Nested" }
            }
        });
        let args = json!({
            "region": "us-west1",
            "city": "Zürich",
            "count": 3,
            "dry": true,
            "bad_space": "x",
            "bad_colon": "x",
            "dup_a": "t1",
            "dup_b": "t2",
            "nested": { "k": "v" }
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
    }
}
