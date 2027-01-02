//! MCP protocol version negotiation (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`,
//! `2024-11-05`), Streamable HTTP routing headers (`MCP-Protocol-Version`, `Mcp-Method`,
//! `Mcp-Name`), stateless `server/discover`, and fail-closed capability sanitization.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, StatusCode};
use mast_core::{MastError, MastResult};
use serde_json::{Map, Value, json};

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

pub const PROTOCOL_HEADER: &str = "mcp-protocol-version";
pub const METHOD_HEADER: &str = "mcp-method";
pub const NAME_HEADER: &str = "mcp-name";

pub const META_PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";
pub const META_TASK_KEY: &str = "io.modelcontextprotocol/task";

/// MCP `2026-07-28` JSON-RPC error code when mirrored HTTP headers disagree with the body.
pub const ERR_HEADER_MISMATCH: i64 = -32020;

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

/// Negotiates an `initialize` `protocolVersion`: echoes a supported client version, or proposes
/// MAST's latest supported version so the client can decide whether to proceed.
pub fn negotiate_initialize_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(supported_version)
        .unwrap_or(LATEST_MCP_PROTOCOL_VERSION)
}

pub(crate) fn set_protocol_header(headers: &mut HeaderMap, version: &str) {
    if let Ok(val) = HeaderValue::from_str(version) {
        headers.insert(PROTOCOL_HEADER, val);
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

/// Validates `MCP-Protocol-Version` (and forbids `Mcp-Method`/`Mcp-Name`) on `GET` and `DELETE`.
pub(crate) fn validate_non_post_headers(
    headers: &HeaderMap,
) -> Result<Option<&'static str>, McpHttpResponse> {
    if headers.contains_key(METHOD_HEADER) || headers.contains_key(NAME_HEADER) {
        return Err(bad_request_rpc_error(
            None,
            ERR_HEADER_MISMATCH,
            "Mcp-Method and Mcp-Name headers are valid only on POST requests",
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
/// `Mcp-Method`, and `Mcp-Name` on a JSON-RPC `POST`.
///
/// Returns the validated effective protocol version (`Some(&'static str)`) when one was declared
/// via header or `_meta` (for `initialize`, unknown requested versions are negotiated rather than
/// rejected unless headers and body contradict each other).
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

    if let Some(method_hdr) = parse_single_header(headers, METHOD_HEADER, id, "Mcp-Method")?
        && method_hdr != rpc.method
    {
        return Err(bad_request_rpc_error(
            id,
            ERR_HEADER_MISMATCH,
            "Mcp-Method header does not match JSON-RPC method",
            None,
        ));
    }

    if let Some(name_hdr) = parse_single_header(headers, NAME_HEADER, id, "Mcp-Name")? {
        let Some(decoded) = decode_mcp_name(name_hdr) else {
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
        // In `initialize`, unknown protocolVersion values negotiate down to MAST's supported version.
        return Ok(declared.and_then(supported_version));
    }

    match declared {
        None => Ok(None),
        Some(ver) => supported_version(ver)
            .map(Some)
            .ok_or_else(|| unsupported_version_response(id, ver)),
    }
}

/// Target entity mirrored in `Mcp-Name` under MCP `2026-07-28` (SEP-2243).
pub fn expected_target_name<'a>(value: &'a Value, method: &str) -> Option<&'a str> {
    let params = value.get("params")?.as_object()?;
    match method {
        "tools/call" | "prompts/get" => params.get("name")?.as_str(),
        "resources/read" => params.get("uri")?.as_str(),
        _ => None,
    }
}

/// Encodes a tool/prompt name or resource URI for the `Mcp-Name` HTTP header.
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

/// Decodes an `Mcp-Name` HTTP header value (`=?base64?...?=` or plain printable ASCII).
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

/// Fails closed on unbrokered capability extensions (`task`, MRTR `inputResponses`) that carry
/// inputs outside `params.arguments`, and strips unsafe client capability advertisements
/// (`sampling`, `elicitation`, `roots`, `tasks`) before forwarding upstream.
pub(crate) fn sanitize_downstream_request(value: &mut Value) -> MastResult<()> {
    let Some(obj) = value.as_object_mut() else {
        return Ok(());
    };
    let (is_cap_call, is_init) = match obj.get("method").and_then(Value::as_str) {
        Some("tools/call" | "prompts/get" | "resources/read") => (true, false),
        Some("initialize") => (false, true),
        _ => (false, false),
    };
    if let Some(params) = obj.get_mut("params").and_then(Value::as_object_mut) {
        if is_cap_call && (params.contains_key("task") || params.contains_key("inputResponses")) {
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
            meta.remove(META_CLIENT_CAPABILITIES_KEY);
        }
        if is_init && params.contains_key("capabilities") {
            params.insert("capabilities".into(), json!({}));
        }
    }
    Ok(())
}

/// Rewrites `params._meta["io.modelcontextprotocol/protocolVersion"]` for an outbound upstream
/// request so stateless `2026-07-28` upstreams receive `_meta` and legacy `2025-x` upstreams do
/// not see unrecognized `2026-07-28` metadata keys.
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
        meta.remove(META_CLIENT_CAPABILITIES_KEY);
        return serde_json::to_vec(&value).ok();
    }
    // Downgrading to a legacy `2025-x` / `2024-11-05` upstream: strip `2026-07-28` `_meta` version.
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

/// Builds a `server/discover` (`2026-07-28` `DiscoverResult`) payload with `cacheScope: "private"`
/// and `ttlMs: 0` so per-Agent policy filtering is never shared or stale-cached across Agents.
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
}
