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
use mast_store::{AuditRepo, CliSessionApproval, CliSessionOutcome, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, hash_token, require_step_up, session_cookie_value};
use crate::cli_login::{ApprovedSession, CLI_LOGIN_POLL_SECS, CliLoginError, CliLoginPoll};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Largest request body of any CLI login endpoint.
pub const MAX_BODY: usize = 4096;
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
            CliLoginError::ConsentChanged => {
                Self::conflict("The signed-in account changed; check the login again")
                    .with_details(json!({ "consent_changed": true }))
            }
            CliLoginError::MalformedVerifier => {
                Self::validation("code_verifier must be 32 bytes in unpadded base64url")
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
fn client_key(parts: &Parts) -> String {
    match parts.extensions.get::<ConnectInfo<SocketAddr>>() {
        Some(ConnectInfo(address)) => address_key(address.ip()),
        None => "unknown".into(),
    }
}

/// Charges one login start to the client, before its body is read.
pub struct StartQuota;

impl FromRequestParts<AppState> for StartQuota {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        state
            .cli_start_limiter
            .check_and_record(&client_key(parts), now_ms())?;
        Ok(Self)
    }
}

/// Charges one poll to the client, before its body is read.
pub struct PollQuota;

impl FromRequestParts<AppState> for PollQuota {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        state
            .cli_poll_limiter
            .check_and_record(&client_key(parts), now_ms())?;
        Ok(Self)
    }
}

/// One IPv6 client typically controls a whole /64.
fn address_key(ip: IpAddr) -> String {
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
    _: StartQuota,
    ApiJson(body): ApiJson<StartBody>,
) -> ApiResult<Response> {
    let label = validate_label(body.label)?;
    state.purge_cli_logins().await;
    let started = state.cli_logins.start(&body.code_challenge, label)?;
    let mut authorize_url = url::Url::parse(&format!("{}/cli-login", state.browser_base_url))
        .map_err(|_| ApiError::internal())?;
    authorize_url
        .query_pairs_mut()
        .append_pair("id", &started.login_id)
        .append_pair("code", &started.user_code);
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
pub struct InspectBody {
    login_id: String,
    user_code: String,
}

/// `POST /api/v1/auth/cli/inspect`: what the approval page shows, and the token that ties the
/// User's decision to it.
pub async fn inspect(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<InspectBody>,
) -> ApiResult<Response> {
    state
        .auth_limiter
        .check_and_record(&format!("cli_inspect:{}", auth.user.id), now_ms())?;
    let pending = state.cli_logins.inspect(&body.login_id, &body.user_code)?;
    let consent_token =
        state
            .cli_logins
            .consent_token(&body.login_id, &auth.session.id, &auth.user.id);
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(json!({
            "status": "pending",
            "label": pending.label,
            "expires_in": pending.expires_in.as_secs(),
            "user": { "id": auth.user.id, "username": auth.user.username, "role": auth.user.role },
            "consent_token": consent_token,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DecideBody {
    login_id: String,
    user_code: String,
    /// From `inspect`, for the User and session the login was shown to.
    consent_token: String,
}

/// Checks run before anything else, a step-up included: whoever is signed in now must be the
/// one who was shown the login.
fn admit_decision(state: &AppState, auth: &AuthUser, body: &DecideBody) -> ApiResult<()> {
    state
        .auth_limiter
        .check_and_record(&format!("cli_decide:{}", auth.user.id), now_ms())?;
    state.cli_logins.check_consent(
        &body.consent_token,
        &body.login_id,
        &auth.session.id,
        &auth.user.id,
    )?;
    Ok(())
}

/// Runs `work` to its end even if the client disconnects, so that a decision and its Audit
/// Event stay together.
async fn uninterrupted<T: Send + 'static>(
    work: impl Future<Output = ApiResult<T>> + Send + 'static,
) -> ApiResult<T> {
    tokio::spawn(work).await.map_err(|_| ApiError::internal())?
}

/// `POST /api/v1/auth/cli/approve`.
pub async fn approve(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<DecideBody>,
) -> ApiResult<Json<Value>> {
    admit_decision(&state, &auth, &body)?;
    // The CLI inherits this step-up, so it must be recent enough to still be useful there.
    let window_ms = state.jit_step_up_window_ms.min(state.step_up_window_ms);
    require_step_up(&auth, window_ms)?;
    uninterrupted(async move {
        let claim = state
            .cli_logins
            .begin_approval(&body.login_id, &body.user_code)?;
        let (token, token_hash) = generate_session_token();
        let now = now_ms();
        let pickup_ms = state.cli_logins.max_pickup_delay().as_millis() as i64;
        let session = UserSession {
            id: SessionId::new(),
            user_id: auth.user.id.clone(),
            token_hash,
            // Inherited, not renewed: otherwise approving logins in a chain would keep a step-up
            // alive forever, or turn a password or SSO step-up into a stronger one.
            step_up_at: auth.session.step_up_at,
            step_up_method: auth.session.step_up_method.clone(),
            // Only pickup gives it a full lifetime, so one that is never collected ends by
            // itself, even across a restart.
            expires_at: now + pickup_ms.min(state.session_ttl_ms),
            created_at: now,
        };
        let audit_event = decision_event(
            &auth.user.id,
            "cli_login_approved",
            AuditDecision::Allow,
            "CLI login approved in the browser",
            json!({
                "session_id": session.id,
                "label": claim.label(),
                "step_up_method": session.step_up_method,
            }),
        );
        let outcome = state
            .store
            .create_cli_session(CliSessionApproval {
                session,
                parent: auth.session.id,
                step_up_window_ms: window_ms,
                audit_event,
                now_ms: now,
            })
            .await?;
        match outcome {
            CliSessionOutcome::Created => claim.approve(ApprovedSession {
                token,
                expires_at: now + state.session_ttl_ms,
            }),
            CliSessionOutcome::ParentGone => {
                return Err(ApiError::unauthorized("Authentication required"));
            }
            CliSessionOutcome::StepUpChanged => return Err(ApiError::step_up_required(window_ms)),
        }
        Ok(Json(json!({ "status": "approved" })))
    })
    .await
}

fn decision_event(
    user_id: &UserId,
    event_type: &str,
    decision: AuditDecision,
    reason: &str,
    meta: Value,
) -> NewAuditEvent {
    NewAuditEvent {
        id: AuditEventId::new(),
        occurred_at: now_ms(),
        event_type: event_type.into(),
        actor_kind: ActorKind::User,
        actor_id: Some(user_id.to_string()),
        owner_user_id: Some(user_id.clone()),
        vault_id: None,
        service_id: None,
        credential_id: None,
        capability: None,
        decision,
        reason: reason.into(),
        sanitized_meta_json: meta.to_string(),
    }
}

/// `POST /api/v1/auth/cli/deny`. The login is denied even if recording that fails, in which
/// case the request can be repeated.
pub async fn deny(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<DecideBody>,
) -> ApiResult<Json<Value>> {
    admit_decision(&state, &auth, &body)?;
    uninterrupted(async move {
        let claim = state
            .cli_logins
            .begin_denial(&body.login_id, &body.user_code)?;
        let event = decision_event(
            &auth.user.id,
            "cli_login_denied",
            AuditDecision::Deny,
            "CLI login denied in the browser",
            json!({ "label": claim.label() }),
        );
        state.store.append_audit_event(event).await?;
        claim.record_denial();
        Ok(Json(json!({ "status": "denied" })))
    })
    .await
}

#[derive(Deserialize)]
pub struct PollBody {
    login_id: String,
    code_verifier: String,
}

/// `POST /api/v1/auth/cli/poll`. If this fails or is cut off before it answers, the session
/// stays available to the next poll.
pub async fn poll(
    State(state): State<AppState>,
    _: PollQuota,
    ApiJson(body): ApiJson<PollBody>,
) -> ApiResult<Response> {
    let verifier = SecretString::new(body.code_verifier);
    let (approved, claim) = match state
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
        CliLoginPoll::Approved(approved, claim) => (approved, claim),
    };
    let token_hash = hash_token(approved.token.expose_secret());
    // The session may have been revoked, or the User disabled, since the approval.
    let live = state
        .store
        .activate_cli_session(&token_hash, approved.expires_at, now_ms())
        .await?;
    let session = match live {
        true => {
            state
                .store
                .get_session_by_hash(&token_hash, now_ms())
                .await?
        }
        false => None,
    };
    let user = match &session {
        Some(session) => state.store.get_user_by_id(&session.user_id).await?,
        None => None,
    };
    let (Some(session), Some(user)) = (session, user) else {
        claim.collected();
        return Err(CliLoginError::Expired.into());
    };
    let cookie = session_cookie_value(&state, &approved.token, session.expires_at)?;
    let mut response = Json(json!({
        "status": "approved",
        "user": { "id": user.id, "username": user.username, "role": user.role },
        "expires_at": session.expires_at,
    }))
    .into_response();
    let headers = response.headers_mut();
    headers.insert(SET_COOKIE, cookie);
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    claim.collected();
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_clients_are_grouped_by_network_and_mapped_ipv4_is_ipv4() {
        let key = |ip: &str| address_key(ip.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
    }
}
