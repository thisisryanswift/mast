//! Embedded React SPA (`web/apps/ui/dist`) with history-API fallback.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, StatusCode, Uri};
use rust_embed::RustEmbed;

use crate::error::ApiError;

#[derive(RustEmbed)]
#[folder = "../../web/apps/ui/dist"]
struct Assets;

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const NO_CACHE: &str = "no-cache";

fn is_reserved(path: &str) -> bool {
    [
        "/api",
        "/mcp",
        "/proxy",
        "/oauth",
        "/oauth2",
        "/.well-known",
    ]
    .iter()
    .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
}

fn asset_response(path: &str, file: rust_embed::EmbeddedFile) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") {
        IMMUTABLE
    } else {
        NO_CACHE
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime.as_ref())
        .header(CACHE_CONTROL, cache)
        .body(Body::from(file.data.into_owned()))
        .expect("static response")
}

/// Fallback for nested `/api/v1` and `/mcp` routers (which see prefix-stripped paths).
pub async fn json_not_found() -> Response {
    ApiError::not_found("Route not found").into_response()
}

/// Router fallback: JSON 404 for API/MCP/proxy/OAuth/well-known paths, static assets, else `index.html`.
pub async fn fallback(method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if is_reserved(path) {
        return ApiError::not_found("Route not found").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "not_found",
            "Method not allowed",
        )
        .into_response();
    }
    let relative = path.trim_start_matches('/');
    if !relative.is_empty()
        && let Some(file) = Assets::get(relative)
    {
        return asset_response(relative, file);
    }
    // Missing hashed assets must 404 rather than return HTML.
    if relative.starts_with("assets/") {
        return ApiError::not_found("Asset not found").into_response();
    }
    match Assets::get("index.html") {
        Some(file) => asset_response("index.html", file),
        None => ApiError::not_found("Web UI is not built").into_response(),
    }
}
