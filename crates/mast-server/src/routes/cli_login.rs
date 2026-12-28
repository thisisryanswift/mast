//! `mast login --browser`: a signed-in User approves a CLI login from the Web UI, and the CLI
//! collects the resulting session with its PKCE verifier. See [`crate::cli_login`].

use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, SET_COOKIE};
use http::request::Parts;
use mast_core::*;
use mast_crypto::generate_session_token;
use mast_store::UserRepo;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, hash_token, require_step_up, session_cookie_value};
use crate::cli_login::{CLI_LOGIN_POLL_SECS, CliLoginError, CliLoginPoll};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::audit_user;

const MAX_LABEL_CHARS: usize = 64;

impl From<CliLoginError> for ApiError {
    fn from(error: CliLoginError) -> Self {
        match error {
            CliLoginError::NotFound => {
                Self::not_found("This CLI login does not exist or was already used")
            }
            CliLoginError::Expired => Self::new(
                StatusCode::GONE,
                "not_found",
                "This CLI login expired; run `mast login` again",
            ),
            CliLoginError::AlreadyDecided => {
                Self::conflict("This CLI login was already approved or denied")
            }
            CliLoginError::Denied => Self::forbidden("This CLI login was denied"),
            CliLoginError::WrongVerifier => Self::unauthorized("Invalid code_verifier"),
            CliLoginError::InvalidChallenge => {
                Self::validation("code_challenge must be a base64url SHA-256 digest")
            }
            CliLoginError::Full => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many pending CLI logins; try again shortly",
            ),
        }
    }
}

/// Rate-limit key for the connecting address. Forwarding headers are client-controlled and
/// ignored, so clients behind one reverse proxy share a limit.
pub struct ClientKey(String);

impl<S: Send + Sync> FromRequestParts<S> for ClientKey {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            match parts.extensions.get::<ConnectInfo<SocketAddr>>() {
                Some(ConnectInfo(address)) => client_key(address.ip()),
                None => "unknown".into(),
            },
        ))
    }
}

/// One IPv6 client typically controls a whole /64.
fn client_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
    }
}

#[derive(Deserialize)]
pub struct StartBody {
    code_challenge: String,
    label: Option<String>,
}

/// The label is shown on the approval page and audited, so it must be plain text.
fn validate_label(label: Option<String>) -> ApiResult<Option<String>> {
    let Some(label) = label.map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()) else {
        return Ok(None);
    };
    if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(mast_policy::is_unprintable) {
        return Err(ApiError::validation(format!(
            "label must be at most {MAX_LABEL_CHARS} printable characters"
        )));
    }
    Ok(Some(label))
}

/// `POST /api/v1/auth/cli/start`.
pub async fn start(
    State(state): State<AppState>,
    client: ClientKey,
    ApiJson(body): ApiJson<StartBody>,
) -> ApiResult<Response> {
    state
        .auth_limiter
        .check_and_record(&format!("cli_start:{}", client.0), now_ms())?;
    let label = validate_label(body.label)?;
    state.purge_cli_logins().await;
    let started = state
        .cli_logins
        .start(&body.code_challenge, label.clone())?;
    let mut authorize_url = url::Url::parse(&format!("{}/cli-login", state.public_base_url))
        .map_err(|_| ApiError::internal())?;
    authorize_url
        .query_pairs_mut()
        .append_pair("id", &started.login_id)
        .append_pair("code", &started.user_code);
    if let Some(label) = &label {
        authorize_url.query_pairs_mut().append_pair("label", label);
    }
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(json!({
            "login_id": started.login_id,
            "user_code": started.user_code,
            "authorize_url": authorize_url.as_str(),
            "expires_in": state.cli_logins.ttl().as_secs(),
            "poll_interval": CLI_LOGIN_POLL_SECS,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DecideBody {
    login_id: String,
    user_code: String,
}

/// `POST /api/v1/auth/cli/approve`.
pub async fn approve(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<DecideBody>,
) -> ApiResult<Json<Value>> {
    // The CLI inherits this step-up, so it must be recent enough to still be useful there.
    require_step_up(
        &auth,
        state.jit_step_up_window_ms.min(state.step_up_window_ms),
    )?;
    state
        .auth_limiter
        .check_and_record(&format!("cli_decide:{}", auth.user.id), now_ms())?;
    let approval = state
        .cli_logins
        .begin_approval(&body.login_id, &body.user_code)?;

    let (token, token_hash) = generate_session_token();
    let now = now_ms();
    let session = UserSession {
        id: SessionId::new(),
        user_id: auth.user.id.clone(),
        token_hash: token_hash.clone(),
        // Inherited, not renewed: otherwise approving logins in a chain would keep a step-up
        // alive forever, or turn a password or SSO step-up into a stronger one.
        step_up_at: auth.session.step_up_at,
        step_up_method: auth.session.step_up_method.clone(),
        expires_at: now + state.session_ttl_ms,
        created_at: now,
    };
    state.store.create_session(&session).await?;
    let label = approval.label().map(str::to_owned);
    let published = match confirm_approval(&state, &auth, &session, label.as_deref()).await {
        Ok(()) => approval.complete(token).map_err(ApiError::from),
        Err(error) => Err(error),
    };
    if let Err(error) = published {
        state.store.delete_session_by_hash(&token_hash).await?;
        return Err(error);
    }
    Ok(Json(json!({ "status": "approved" })))
}

/// Runs once the new session exists, so a concurrent sign-out or password change either
/// removed it already or is noticed here.
async fn confirm_approval(
    state: &AppState,
    auth: &AuthUser,
    session: &UserSession,
    label: Option<&str>,
) -> ApiResult<()> {
    state
        .store
        .get_session_by_hash(&auth.session.token_hash, now_ms())
        .await?
        .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "cli_login_approved",
        AuditDecision::Allow,
        "CLI login approved in the browser",
        None,
        None,
        json!({
            "session_id": session.id,
            "label": label,
            "step_up_method": session.step_up_method,
        }),
    )
    .await?;
    Ok(())
}

/// `POST /api/v1/auth/cli/deny`.
pub async fn deny(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<DecideBody>,
) -> ApiResult<Json<Value>> {
    state
        .auth_limiter
        .check_and_record(&format!("cli_decide:{}", auth.user.id), now_ms())?;
    let label = state.cli_logins.deny(&body.login_id, &body.user_code)?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "cli_login_denied",
        AuditDecision::Deny,
        "CLI login denied in the browser",
        None,
        None,
        json!({ "label": label }),
    )
    .await?;
    Ok(Json(json!({ "status": "denied" })))
}

#[derive(Deserialize)]
pub struct PollBody {
    login_id: String,
    code_verifier: String,
}

/// `POST /api/v1/auth/cli/poll`.
pub async fn poll(
    State(state): State<AppState>,
    client: ClientKey,
    ApiJson(body): ApiJson<PollBody>,
) -> ApiResult<Response> {
    let verifier = SecretString::new(body.code_verifier);
    state
        .cli_poll_limiter
        .check_and_record(&client.0, now_ms())?;
    let token = match state
        .cli_logins
        .poll(&body.login_id, verifier.expose_secret())?
    {
        CliLoginPoll::Pending => {
            return Ok((
                [(CACHE_CONTROL, "no-store")],
                Json(json!({ "status": "pending" })),
            )
                .into_response());
        }
        CliLoginPoll::Approved(token) => token,
    };
    // The session may have been revoked, or the User disabled, since the approval.
    let gone = || ApiError::from(CliLoginError::Expired);
    let session = state
        .store
        .get_session_by_hash(&hash_token(token.expose_secret()), now_ms())
        .await?
        .ok_or_else(gone)?;
    let user = state
        .store
        .get_user_by_id(&session.user_id)
        .await?
        .filter(|user| user.disabled_at.is_none())
        .ok_or_else(gone)?;
    let cookie = session_cookie_value(&state, &token)?;
    let mut response = Json(json!({
        "status": "approved",
        "user": { "id": user.id, "username": user.username, "role": user.role },
        "expires_at": session.expires_at,
    }))
    .into_response();
    let headers = response.headers_mut();
    headers.insert(SET_COOKIE, cookie);
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    Ok(response)
}
