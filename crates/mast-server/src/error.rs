//! Uniform JSON error envelope (`docs/api-contract.md`): `{ "error": { code, message, details } }`.
//!
//! Messages never include secret values. Internal/crypto/storage failures are reported
//! with a generic message and logged server-side without payloads.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::header::WWW_AUTHENTICATE;
use http::{HeaderValue, StatusCode};
use mast_core::MastError;
use serde_json::{Value, json};

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Value,
    /// The caller failed Agent authentication, so the response carries a Bearer challenge.
    agent_challenge: bool,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: json!({}),
            agent_challenge: false,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    /// `401 unauthorized` with `WWW-Authenticate: Bearer realm="mast"`: a missing, invalid or
    /// revoked Agent token. Nothing else may send this challenge, because clients answer it by
    /// discarding their token and starting a new OAuth flow with MAST.
    pub fn agent_unauthorized() -> Self {
        Self {
            agent_challenge: true,
            ..Self::unauthorized("Valid Agent token required")
        }
    }

    /// For errors of the MCP gateway and the brokers, which check the Agent again. Their only
    /// `Unauthorized` is that check; upstream Credential failures are `UpstreamAuth`.
    pub fn from_agent_plane(error: MastError) -> Self {
        match error {
            MastError::Unauthorized(_) => Self::agent_unauthorized(),
            other => other.into(),
        }
    }

    /// `401 unauthorized` signalling that the active login MFA challenge is terminal
    /// (expired, burned, unavailable, or invalidated by credential change) so clients can
    /// return to the sign-in form deterministically without parsing prose.
    pub fn mfa_challenge_expired(message: impl Into<String>) -> Self {
        Self::unauthorized(message).with_details(json!({ "challenge_expired": true }))
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    pub fn service_disabled(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "service_disabled", message)
    }

    pub fn egress_forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "egress_forbidden", message)
    }

    pub fn step_up_required(window_ms: i64) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "step_up_required",
            "Recent step-up authentication is required for this action",
        )
        .with_details(json!({ "step_up_window_ms": window_ms }))
    }

    pub fn vault_locked(message: impl Into<String>) -> Self {
        Self::new(StatusCode::LOCKED, "vault_locked", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_error",
            message,
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Internal server error",
        )
    }
}

impl From<MastError> for ApiError {
    fn from(error: MastError) -> Self {
        match error {
            MastError::Unauthorized(m) => Self::unauthorized(m),
            MastError::Forbidden(m) => Self::forbidden(m),
            MastError::ServiceDisabled(m) => Self::service_disabled(m),
            MastError::EgressForbidden(m) => Self::egress_forbidden(m),
            MastError::StepUpRequired(m) => Self::new(StatusCode::FORBIDDEN, "step_up_required", m),
            MastError::VaultLocked(_) => Self::vault_locked("Vault is locked"),
            MastError::NotFound(m) if m.ends_with("not found") => Self::not_found(m),
            MastError::NotFound(m) => Self::not_found(format!("{m} not found")),
            MastError::Conflict(m) => Self::conflict(conflict_message(&m)),
            MastError::Validation(m) => Self::validation(m),
            MastError::RateLimited(m) => {
                Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", m)
            }
            // mast-mcp builds upstream errors from fixed, secret-free strings.
            MastError::Upstream(m) => Self::new(StatusCode::BAD_GATEWAY, "internal_error", m),
            // Also fixed strings, from mast-mcp and mast-broker.
            MastError::UpstreamAuth(m) => {
                Self::new(StatusCode::BAD_GATEWAY, "upstream_auth_failed", m)
            }
            MastError::Crypto(_) | MastError::Storage(_) | MastError::Internal(_) => {
                tracing::error!(kind = error.api_code(), "internal error: {error}");
                Self::internal()
            }
        }
    }
}

/// Store conflicts surface SQLite constraint text; translate into friendly, schema-free messages.
fn conflict_message(raw: &str) -> String {
    if raw.contains("UNIQUE") {
        if raw.contains("vaults.") {
            return "A Vault with this slug already exists".into();
        }
        if raw.contains("services.") {
            return "A Service with this slug already exists in this Vault".into();
        }
        if raw.contains("agents.") {
            return "An Agent with this slug already exists".into();
        }
        if raw.contains("grants.") {
            return "A Grant for this Agent and Service already exists".into();
        }
        if raw.contains("users.username") {
            return "A User with this username already exists".into();
        }
        if raw.contains("users.email") {
            return "A User with this email already exists".into();
        }
        return "An item with the same identifier already exists".into();
    }
    raw.to_owned()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({
                "error": { "code": self.code, "message": self.message, "details": self.details }
            })),
        )
            .into_response();
        if self.agent_challenge {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"mast\""),
            );
        }
        response
    }
}
