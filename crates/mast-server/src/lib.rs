//! MAST HTTP server: management API (`docs/api-contract.md`), WebAuthn/Passkeys,
//! upstream OAuth callback, MCP gateway routes, and the embedded Web UI.

pub mod auth;
pub mod demo;
pub mod dto;
pub mod error;
pub mod routes;
pub mod spa;
pub mod state;
pub mod vault_keys;

use axum::Router;
use axum::middleware;
use axum::routing::{any, delete, get, patch, post, put};

pub use state::{AppState, ServerConfig};

use routes::{
    agents, approvals, audit, auth as auth_routes, grants, mcp, notifications, passkeys, services,
    vaults,
};

/// Builds the complete Axum router for an [`AppState`].
pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(auth_routes::health))
        .route("/auth/status", get(auth_routes::status))
        .route("/auth/setup", post(auth_routes::setup))
        .route("/auth/login", post(auth_routes::login))
        .route("/auth/logout", post(auth_routes::logout))
        .route("/auth/me", get(auth_routes::me))
        .route(
            "/auth/step-up/password",
            post(auth_routes::step_up_password),
        )
        .route("/auth/step-up/passkey/start", post(passkeys::step_up_start))
        .route(
            "/auth/step-up/passkey/finish",
            post(passkeys::step_up_finish),
        )
        .route(
            "/auth/passkeys/register/start",
            post(passkeys::register_start),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(passkeys::register_finish),
        )
        .route("/auth/passkeys/login/start", post(passkeys::login_start))
        .route("/auth/passkeys/login/finish", post(passkeys::login_finish))
        .route("/auth/passkeys/{id}", delete(passkeys::delete_passkey))
        .route("/vaults", get(vaults::list).post(vaults::create))
        .route("/vaults/panic-lock", post(vaults::panic_lock))
        .route("/vaults/{id}", patch(vaults::patch).delete(vaults::delete))
        .route("/vaults/{id}/lock", post(vaults::lock))
        .route("/vaults/{id}/unlock", post(vaults::unlock))
        .route("/vaults/{id}/recovery-kit", post(vaults::recovery_kit))
        .route(
            "/vaults/{id}/services",
            get(services::list).post(services::create),
        )
        .route(
            "/services/{id}",
            get(services::get)
                .patch(services::patch)
                .delete(services::delete),
        )
        .route("/services/{id}/oauth/start", post(services::oauth_start))
        .route(
            "/services/{id}/oauth/paste-redirect",
            post(services::oauth_paste_redirect),
        )
        .route("/services/{id}/tools/sync", post(services::tools_sync))
        .route("/agents", get(agents::list).post(agents::create))
        .route("/agents/{id}", delete(agents::delete))
        .route("/agents/{id}/tokens", post(agents::mint_token))
        .route(
            "/agents/{id}/tokens/{token_id}",
            delete(agents::revoke_token),
        )
        .route("/grants", get(grants::list).post(grants::create))
        .route("/grants/{id}", patch(grants::patch).delete(grants::delete))
        .route("/grants/{id}/rules", put(grants::put_rules))
        .route("/approvals", get(approvals::list))
        .route("/approvals/{id}", get(approvals::get))
        .route("/approvals/{id}/decide", post(approvals::decide))
        .route(
            "/notifications/channels",
            get(notifications::list).post(notifications::create),
        )
        .route(
            "/notifications/channels/{id}",
            delete(notifications::delete),
        )
        .route(
            "/notifications/channels/{id}/test",
            post(notifications::test),
        )
        .route("/audit", get(audit::list))
        .route("/audit/verify", post(audit::verify))
        .fallback(spa::json_not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::csrf_guard,
        ));

    let mcp_routes = Router::new()
        .route("/{vault}/{service}", any(mcp::streamable))
        .route("/{vault}/{service}/sse", get(mcp::sse))
        .route("/{vault}/{service}/messages", post(mcp::messages))
        .route("/u/{username}/{vault}/{service}", any(mcp::streamable_user))
        .route("/u/{username}/{vault}/{service}/sse", get(mcp::sse_user))
        .route(
            "/u/{username}/{vault}/{service}/messages",
            post(mcp::messages_user),
        )
        .fallback(spa::json_not_found)
        .layer(axum::middleware::map_response(|r| async {
            mcp::with_bearer_challenge(r)
        }));

    Router::new()
        .nest("/api/v1", api)
        .nest("/mcp", mcp_routes)
        .route("/oauth/callback", get(services::oauth_callback))
        .fallback(spa::fallback)
        .layer(middleware::map_response(add_security_headers))
        .with_state(state)
}

async fn add_security_headers(mut response: axum::response::Response) -> axum::response::Response {
    use http::HeaderValue;
    use http::header::{
        CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    };

    let headers = response.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// Serves the router until the listener fails. Long-lived MCP streams are never timed out.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    axum::serve(listener, build_router(state)).await
}
