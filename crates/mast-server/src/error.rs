//! Uniform JSON error envelope (`docs/api-contract.md`): `{ "error": { code, message, details } }`.
//!
//! Messages never include secret values. Internal/crypto/storage failures are reported
//! with a generic message and logged server-side without payloads.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::MastError;
use serde_json::{Value, json};

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Value,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: json!({}),
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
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
        (
            self.status,
            Json(json!({
                "error": { "code": self.code, "message": self.message, "details": self.details }
            })),
        )
            .into_response()
    }
}
