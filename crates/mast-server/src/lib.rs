//! MAST HTTP server: management API (`docs/api-contract.md`), WebAuthn/Passkeys,
//! upstream OAuth callback, MCP gateway routes, and the embedded Web UI.

pub mod audit_verify;
pub mod auth;
pub mod cimd;
pub mod cli_login;
#[cfg(any(feature = "demo-upstream", feature = "test-support", test))]
pub mod demo;
/// Release builds have no demo servers, only the escaping that `routes` imports from here.
#[cfg(not(any(feature = "demo-upstream", feature = "test-support", test)))]
pub(crate) mod demo {
    pub(crate) use crate::html_escape;
}
pub mod dto;
pub mod error;
pub mod mfa_login;
pub mod passkey_proof;
pub mod routes;
pub mod service_config;
pub mod service_edit;
pub mod spa;
pub mod state;
pub mod static_oauth_client;
pub mod vault_keys;

use axum::Router;
use axum::middleware;
use axum::routing::{any, delete, get, patch, post, put};

pub use spa::UiDir;
pub use state::{AppState, ServerConfig};

use routes::{
    agents, approvals, audit, auth as auth_routes, bundles, cli_login as cli_login_routes, grants,
    mcp, mfa, notifications, oauth_as, oidc, passkeys, presets, proxy, services, ssh, users,
    vaults,
};

/// Builds the complete Axum router for an [`AppState`].
pub fn build_router(state: AppState) -> Router {
    build_router_with_ui_dir(state, None)
}

/// [`build_router`] with the Web UI read from `ui_dir` (development only) when given, instead
/// of the embedded build.
pub fn build_router_with_ui_dir(state: AppState, ui_dir: Option<UiDir>) -> Router {
    let cli_login = Router::new()
        .route("/auth/cli/start", post(cli_login_routes::start))
        .route("/auth/cli/inspect", post(cli_login_routes::inspect))
        .route("/auth/cli/approve", post(cli_login_routes::approve))
        .route("/auth/cli/deny", post(cli_login_routes::deny))
        .route("/auth/cli/poll", post(cli_login_routes::poll))
        .layer(axum::extract::DefaultBodyLimit::max(
            cli_login_routes::MAX_BODY,
        ));

    let api = Router::new()
        .merge(cli_login)
        .route("/health", get(auth_routes::health))
        .route("/auth/status", get(auth_routes::status))
        .route("/auth/setup", post(auth_routes::setup))
        .route("/auth/login", post(auth_routes::login))
        .route("/auth/mfa/verify", post(mfa::verify_login))
        .route("/auth/mfa/passkey/start", post(passkeys::mfa_passkey_start))
        .route(
            "/auth/mfa/passkey/finish",
            post(passkeys::mfa_passkey_finish),
        )
        .route("/auth/mfa/totp/setup", post(mfa::totp_setup))
        .route("/auth/mfa/totp/confirm", post(mfa::totp_confirm))
        .route("/auth/mfa/totp/disable", post(mfa::totp_disable))
        .route(
            "/auth/mfa/recovery-codes/regenerate",
            post(mfa::regenerate_recovery_codes),
        )
        .route("/auth/mfa/policy", post(mfa::update_mfa_policy))
        .route("/auth/logout", post(auth_routes::logout))
        .route("/auth/me", get(auth_routes::me))
        .route("/auth/change-password", post(auth_routes::change_password))
        .route(
            "/auth/step-up/password",
            post(auth_routes::step_up_password),
        )
        .route("/auth/step-up/totp", post(mfa::step_up_totp))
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
        .route("/auth/register", post(users::register))
        .route("/auth/oidc/providers", get(oidc::providers))
        .route("/auth/oidc/login", get(oidc::login))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/users", get(users::list))
        .route("/users/directory", get(users::directory))
        .route(
            "/users/invites",
            get(users::list_invites).post(users::create_invite),
        )
        .route("/users/invites/{id}", delete(users::delete_invite))
        .route("/users/{id}", patch(users::patch))
        .route("/users/{id}/reset-mfa", post(users::reset_mfa))
        .route("/bundles", get(bundles::list).post(bundles::create))
        .route(
            "/bundles/{id}",
            patch(bundles::patch).delete(bundles::delete),
        )
        .route("/ca/cert", get(services::ca_cert))
        .route("/vaults", get(vaults::list).post(vaults::create))
        .route("/vaults/panic-lock", post(vaults::panic_lock))
        .route("/vaults/{id}", patch(vaults::patch).delete(vaults::delete))
        .route("/vaults/{id}/lock", post(vaults::lock))
        .route("/vaults/{id}/unlock", post(vaults::unlock))
        .route("/vaults/{id}/recovery-kit", post(vaults::recovery_kit))
        .route(
            "/vaults/{id}/members",
            get(vaults::list_members).post(vaults::add_member),
        )
        .route(
            "/vaults/{id}/members/{user_id}",
            patch(vaults::patch_member).delete(vaults::remove_member),
        )
        .route("/vaults/{id}/rotate-key", post(vaults::rotate_key))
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
        .route(
            "/services/{id}/oauth/metadata",
            get(services::oauth_metadata),
        )
        .route("/services/{id}/oauth/start", post(services::oauth_start))
        .route(
            "/services/{id}/oauth/paste-redirect",
            post(services::oauth_paste_redirect),
        )
        .route("/services/{id}/tools/sync", post(services::tools_sync))
        .route("/services/{id}/presets", get(presets::get))
        .route("/services/{id}/policy-preview", post(presets::preview))
        .route("/services/{id}/edit-preview", post(services::edit_preview))
        .route(
            "/services/{id}/credential",
            put(services::rotate_credential),
        )
        .route("/agents", get(agents::list).post(agents::create))
        .route("/agents/{id}", patch(agents::patch).delete(agents::delete))
        .route("/agents/{id}/tokens", post(agents::mint_token))
        .route(
            "/agents/{id}/tokens/{token_id}",
            delete(agents::revoke_token),
        )
        .route("/grants", get(grants::list).post(grants::create))
        .route("/grants/{id}", patch(grants::patch).delete(grants::delete))
        .route("/grants/{id}/rules", put(grants::put_rules))
        .route("/approvals", get(approvals::list))
        .route("/approvals/stream", get(approvals::stream))
        .route("/approvals/{id}", get(approvals::get))
        .route("/approvals/{id}/decide", post(approvals::decide))
        .route(
            "/approvals/{id}/passkey-approve/start",
            post(approvals::passkey_approve_start),
        )
        .route(
            "/approvals/{id}/passkey-approve/finish",
            post(approvals::passkey_approve_finish),
        )
        .route(
            "/notifications/channels",
            get(notifications::list).post(notifications::create),
        )
        .route(
            "/notifications/channels/{id}",
            patch(notifications::update).delete(notifications::delete),
        )
        .route(
            "/notifications/channels/{id}/test",
            post(notifications::test),
        )
        .route("/audit", get(audit::list))
        .route("/audit/verify", get(audit::verify).post(audit::verify))
        .route("/audit/verifying-key", get(audit::verifying_key))
        .route("/audit/checkpoint", post(audit::checkpoint))
        .fallback(spa::json_not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::csrf_guard,
        ));

    // Agent-plane and quick-action endpoints under /api/v1 authenticate with Bearer tokens (never
    // cookies), so they sit outside the browser CSRF middleware. `ssh/ca-pubkey` is a
    // read-only GET that also accepts the owning human session.
    let agent_api = Router::new()
        .route("/services/{id}/ssh/ca-pubkey", get(ssh::ca_pubkey))
        .route("/services/{id}/ssh/sign", post(ssh::sign))
        .route("/services/{id}/secret/checkout", post(ssh::checkout))
        // Authenticated by a single-use `mast_act_...` token from a notification button.
        .route("/approvals/quick-decide", post(approvals::quick_decide));
    let api = agent_api.merge(api);

    let mcp_routes = Router::new()
        .route("/{vault}/{service}", any(mcp::streamable))
        .route("/{vault}/{service}/sse", get(mcp::sse))
        .route("/{vault}/{service}/messages", post(mcp::messages))
        .route("/u/{username}/{vault}/{service}", any(mcp::streamable))
        .route("/u/{username}/{vault}/{service}/sse", get(mcp::sse))
        .route(
            "/u/{username}/{vault}/{service}/messages",
            post(mcp::messages),
        )
        .route("/bundles/{bundle}", any(mcp::bundle))
        .route("/u/{username}/bundles/{bundle}", any(mcp::bundle_user))
        .fallback(spa::json_not_found);

    let proxy_routes = Router::new()
        .route("/{vault}/{service}", any(proxy::handle))
        .route("/{vault}/{service}/{*path}", any(proxy::handle))
        .route("/u/{username}/{vault}/{service}", any(proxy::handle))
        .route(
            "/u/{username}/{vault}/{service}/{*path}",
            any(proxy::handle),
        )
        .fallback(spa::json_not_found)
        .layer(axum::extract::DefaultBodyLimit::max(proxy::MAX_PROXY_BODY));

    Router::new()
        .nest("/api/v1", api)
        .nest("/mcp", mcp_routes)
        .nest("/proxy", proxy_routes)
        .route("/oauth/callback", get(services::oauth_callback))
        .route(
            "/oauth/client-metadata.json",
            get(services::oauth_client_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_as::as_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_as::resource_metadata),
        )
        .route("/oauth2/register", post(oauth_as::register))
        .route(
            "/oauth2/authorize",
            get(oauth_as::authorize_page).post(oauth_as::authorize_decision),
        )
        .route("/oauth2/token", post(oauth_as::token))
        .fallback(move |method, uri| spa::fallback(ui_dir.clone(), method, uri))
        .layer(middleware::map_response(add_security_headers))
        .with_state(state)
}

async fn add_security_headers(mut response: axum::response::Response) -> axum::response::Response {
    use http::HeaderValue;
    use http::header::{
        CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    };

    let headers = response.headers_mut();
    // Handlers may set a stricter page-specific policy (e.g. the OAuth consent page).
    if !headers.contains_key(CONTENT_SECURITY_POLICY) {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'",
            ),
        );
    }
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// Escapes text for HTML element content and quoted attribute values.
pub(crate) fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Serves the router until the listener fails. Long-lived MCP streams are never timed out.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    serve_with_ui_dir(listener, state, None).await
}

/// [`serve`] with the Web UI of [`build_router_with_ui_dir`].
pub async fn serve_with_ui_dir(
    listener: tokio::net::TcpListener,
    state: AppState,
    ui_dir: Option<UiDir>,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        build_router_with_ui_dir(state, ui_dir)
            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
}
