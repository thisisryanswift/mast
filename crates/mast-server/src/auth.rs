//! Human session auth (`mast_session` cookie), CSRF enforcement, and step-up checks.

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{COOKIE, ORIGIN, SET_COOKIE};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method};
use mast_core::*;
use mast_crypto::generate_session_token;
use mast_store::{MfaRepo, UserRepo};
use serde_json::json;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::dto::user_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "mast_session";
pub const CSRF_HEADER: &str = "x-mast-csrf";

/// An authenticated human session.
#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user: User,
    pub session: UserSession,
}

impl AuthUser {
    pub fn step_up_valid_until(&self, window_ms: i64) -> Option<i64> {
        self.session.step_up_at.map(|at| at + window_ms)
    }
}

pub fn hash_token(token: &str) -> Vec<u8> {
    Sha512::digest(token.as_bytes()).to_vec()
}

/// Whether `token` has the form of every session token: 32 bytes in unpadded base64url.
pub fn is_session_token(token: &str) -> bool {
    crate::cli_login::decode_32(token).is_some()
}

pub fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        authenticate(&parts.headers, state)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))
    }
}

/// Resolves the session cookie to an active session + enabled User, or `None`.
pub async fn authenticate(headers: &HeaderMap, state: &AppState) -> ApiResult<Option<AuthUser>> {
    let Some(token) = session_token_from_headers(headers) else {
        return Ok(None);
    };
    let Some(session) = state
        .store
        .get_session_by_hash(&hash_token(&token), now_ms())
        .await?
    else {
        return Ok(None);
    };
    let Some(user) = state
        .store
        .get_user_by_id(&session.user_id)
        .await?
        .filter(|user| user.disabled_at.is_none())
    else {
        return Ok(None);
    };
    Ok(Some(AuthUser { user, session }))
}

/// A session just created, and the cookie that signs the client in with it.
pub struct SignedIn {
    pub cookie: HeaderValue,
    step_up_valid_until: i64,
}

impl SignedIn {
    /// The `200` every completed login answers with. `recovery_codes_remaining` is reported
    /// only by logins with a TOTP or recovery code.
    pub fn respond(self, user: &User, recovery_codes_remaining: Option<i64>) -> Response {
        let mut body = json!({
            "user": user_dto(user),
            "step_up_valid_until": self.step_up_valid_until,
        });
        if let Some(remaining) = recovery_codes_remaining {
            body["recovery_codes_remaining"] = json!(remaining);
        }
        (set_cookie_headers(self.cookie), Json(body)).into_response()
    }
}

/// What a User proved to log in. The store checks it again in the transaction that creates
/// the session, so that a concurrent change to the account cannot race the login.
pub enum LoginProof<'a> {
    /// The password alone, which is not enough with TOTP or a strong-auth policy.
    Password { hash: &'a str },
    /// The password and a TOTP or recovery code; `method` says which.
    Code {
        password_hash: &'a str,
        method: &'a str,
    },
    /// A Passkey, whose use is recorded with the session, after a password if one was needed.
    Passkey {
        used: &'a PasskeyUse,
        password_hash: Option<&'a str>,
    },
}

/// A verified Passkey assertion, and what it changes on the stored Passkey.
pub struct PasskeyUse {
    pub id: PasskeyId,
    pub previous_json: String,
    pub next_json: String,
}

/// A session for `user`, stepped up just now by `method`, and its token.
fn new_session(state: &AppState, user: &User, method: &str) -> (SecretString, UserSession) {
    let (token, token_hash) = generate_session_token();
    let now = now_ms();
    let session = UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash,
        step_up_at: Some(now),
        step_up_method: Some(method.to_owned()),
        expires_at: now + state.session_ttl_ms,
        created_at: now,
    };
    (token, session)
}

fn signed_in(state: &AppState, token: &SecretString, session: &UserSession) -> ApiResult<SignedIn> {
    Ok(SignedIn {
        cookie: session_cookie_value(state, token, session.expires_at)?,
        step_up_valid_until: session.step_up_at.unwrap_or(session.created_at)
            + state.step_up_window_ms,
    })
}

/// Signs `user` in after something other than a login proved who they are: creating the
/// account, or an identity provider. `method` is what the step-up counts as.
pub async fn create_session(state: &AppState, user: &User, method: &str) -> ApiResult<SignedIn> {
    let (token, session) = new_session(state, user, method);
    state.store.create_session(&session).await?;
    signed_in(state, &token, &session)
}

/// Signs `user` in with `proof`, or returns `None` if it no longer holds: the User was
/// disabled, or the password, Passkey or login policy changed since it was verified.
pub async fn log_in(
    state: &AppState,
    user: &User,
    proof: LoginProof<'_>,
) -> ApiResult<Option<SignedIn>> {
    let method = match &proof {
        LoginProof::Password { .. } => "password",
        LoginProof::Code { method, .. } => method,
        LoginProof::Passkey { .. } => "passkey",
    };
    let (token, session) = new_session(state, user, method);
    let created = match proof {
        LoginProof::Password { hash } => {
            state
                .store
                .create_session_if_password_matches(&session, hash)
                .await?
        }
        LoginProof::Code { password_hash, .. } => {
            state
                .store
                .create_session_after_mfa(&session, password_hash)
                .await?
        }
        LoginProof::Passkey {
            used,
            password_hash,
        } => {
            state
                .store
                .complete_passkey_login_session(
                    &used.id,
                    &used.previous_json,
                    &used.next_json,
                    password_hash,
                    &session,
                    session.created_at,
                )
                .await?
        }
    };
    if !created {
        return Ok(None);
    }
    signed_in(state, &token, &session).map(Some)
}

/// The `Set-Cookie` value that signs a client in with `token`.
///
/// It lasts as long as the session, and is marked sensitive so that nothing logs it.
pub fn session_cookie_value(
    state: &AppState,
    token: &SecretString,
    expires_at: i64,
) -> ApiResult<HeaderValue> {
    let cookie = Zeroizing::new(format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        token.expose_secret(),
        // Rounded up: a session created a moment ago has its full lifetime.
        (expires_at - now_ms()).max(0).saturating_add(999) / 1000,
        if state.cookie_secure { "; Secure" } else { "" }
    ));
    let mut value = HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?;
    value.set_sensitive(true);
    Ok(value)
}

pub fn clear_cookie(state: &AppState) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if state.cookie_secure { "; Secure" } else { "" }
    ))
    .expect("static cookie header")
}

pub fn set_cookie_headers(cookie: HeaderValue) -> [(http::HeaderName, HeaderValue); 1] {
    [(SET_COOKIE, cookie)]
}

/// Fails with `403 step_up_required` unless the session stepped up within `window_ms`.
pub fn require_step_up(auth: &AuthUser, window_ms: i64) -> ApiResult<()> {
    match auth.session.step_up_at {
        Some(at) if now_ms() - at <= window_ms => Ok(()),
        _ => Err(ApiError::step_up_required(window_ms)),
    }
}

/// Fails with `403 step_up_required` unless the session has a fresh step-up backed by a
/// strong local factor (`totp`, `recovery_code`, or `passkey`), preventing password-only or
/// single-factor OIDC sessions from mutating local authentication factors.
pub fn require_strong_local_step_up(auth: &AuthUser, window_ms: i64) -> ApiResult<()> {
    require_step_up(auth, window_ms)?;
    if matches!(
        auth.session.step_up_method.as_deref(),
        Some("totp" | "recovery_code" | "passkey")
    ) {
        Ok(())
    } else {
        Err(ApiError::step_up_required(window_ms))
    }
}

/// Whether the User has a confirmed authenticator app.
pub async fn totp_enabled(state: &AppState, user_id: &UserId) -> ApiResult<bool> {
    Ok(state
        .store
        .get_user_totp(user_id)
        .await?
        .is_some_and(|totp| totp.enabled))
}

/// Whether a password alone no longer counts as a step-up for this User.
pub async fn needs_strong_factor(state: &AppState, user: &User) -> ApiResult<bool> {
    Ok(totp_enabled(state, &user.id).await? || user.require_strong_auth)
}

/// The step-up for changing how the User signs in: with the strongest kind of factor the
/// account already relies on, so that a weaker one cannot replace it.
pub async fn require_factor_step_up(state: &AppState, auth: &AuthUser) -> ApiResult<()> {
    if needs_strong_factor(state, &auth.user).await? {
        require_strong_local_step_up(auth, state.step_up_window_ms)
    } else {
        require_step_up(auth, state.step_up_window_ms)
    }
}

/// CSRF guard for `/api/v1/*`: state-mutating requests must carry `X-MAST-CSRF: 1`
/// and, when the browser sends them, a same-origin `Origin` / `Sec-Fetch-Site`.
pub async fn csrf_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) && let Err(error) = check_csrf(&state, request.headers())
    {
        return error.into_response();
    }
    next.run(request).await
}

pub(crate) fn check_csrf(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ApiError::forbidden("Missing X-MAST-CSRF header"));
    }
    if let Some(origin) = headers.get(ORIGIN) {
        let origin = origin.to_str().unwrap_or_default();
        if !state
            .allowed_origins
            .iter()
            .any(|allowed| allowed == origin)
        {
            return Err(ApiError::forbidden("Cross-origin request rejected"));
        }
    }
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|site| site == "cross-site")
    {
        return Err(ApiError::forbidden("Cross-site request rejected"));
    }
    Ok(())
}
