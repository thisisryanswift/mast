//! Human session auth (`mast_session` cookie), CSRF enforcement, and step-up checks.

use axum::extract::{FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use http::header::{COOKIE, ORIGIN, SET_COOKIE};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method};
use mast_core::*;
use mast_crypto::generate_session_token;
use mast_store::UserRepo;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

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

/// Creates a session (with fresh step-up tagged by `method`) and returns its `Set-Cookie` value.
pub async fn create_session_with_method(
    state: &AppState,
    user: &User,
    method: &str,
) -> ApiResult<(UserSession, HeaderValue)> {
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
    state.store.create_session(&session).await?;
    session_cookie_header(state, token, session)
}

/// Creates a session with default `password` step-up assurance (used by bootstrap/invite register).
pub async fn create_session(
    state: &AppState,
    user: &User,
) -> ApiResult<(UserSession, HeaderValue)> {
    create_session_with_method(state, user, "password").await
}

/// Creates a password-only session if the User is enabled, holds `expected_password_hash`,
/// does not require strong auth, and does not have TOTP enabled.
pub async fn create_session_for_password(
    state: &AppState,
    user: &User,
    expected_password_hash: &str,
) -> ApiResult<Option<(UserSession, HeaderValue)>> {
    let (token, token_hash) = generate_session_token();
    let now = now_ms();
    let session = UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash,
        step_up_at: Some(now),
        step_up_method: Some("password".to_owned()),
        expires_at: now + state.session_ttl_ms,
        created_at: now,
    };
    if !state
        .store
        .create_session_if_password_matches(&session, expected_password_hash)
        .await?
    {
        return Ok(None);
    }
    Ok(Some(session_cookie_header(state, token, session)?))
}

/// Creates a session after verifying a second factor (TOTP or recovery code), re-checking
/// that the User is enabled and still holds `expected_password_hash`.
pub async fn create_session_after_mfa(
    state: &AppState,
    user: &User,
    expected_password_hash: &str,
    method: &str,
) -> ApiResult<Option<(UserSession, HeaderValue)>> {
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
    if !state
        .store
        .create_session_after_mfa(&session, expected_password_hash)
        .await?
    {
        return Ok(None);
    }
    Ok(Some(session_cookie_header(state, token, session)?))
}

/// Atomically records Passkey assertion usage and creates a `step_up_method = "passkey"`
/// session in a single database transaction so a concurrent Passkey deletion or password
/// change cannot race session issuance.
pub async fn create_session_for_passkey_login(
    state: &AppState,
    user: &User,
    passkey_id: &PasskeyId,
    expected_passkey_json: &str,
    new_passkey_json: &str,
    expected_password_hash: Option<&str>,
) -> ApiResult<Option<(UserSession, HeaderValue)>> {
    let (token, token_hash) = generate_session_token();
    let now = now_ms();
    let session = UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash,
        step_up_at: Some(now),
        step_up_method: Some("passkey".to_owned()),
        expires_at: now + state.session_ttl_ms,
        created_at: now,
    };
    if !state
        .store
        .complete_passkey_login_session(
            passkey_id,
            expected_passkey_json,
            new_passkey_json,
            expected_password_hash,
            &session,
            now,
        )
        .await?
    {
        return Ok(None);
    }
    Ok(Some(session_cookie_header(state, token, session)?))
}

fn session_cookie_header(
    state: &AppState,
    token: SecretString,
    session: UserSession,
) -> ApiResult<(UserSession, HeaderValue)> {
    let value = session_cookie_value(state, &token, session.expires_at)?;
    Ok((session, value))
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

/// CSRF guard for `/api/v1/*`: state-mutating requests must carry `X-MAST-CSRF: 1`
/// and, when the browser sends them, a same-origin `Origin` / `Sec-Fetch-Site`.
pub async fn csrf_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) && let Err(error) = check_csrf(&state, request.headers())
    {
        return axum::response::IntoResponse::into_response(error);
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
