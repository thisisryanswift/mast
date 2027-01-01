use thiserror::Error;

pub type MastResult<T> = Result<T, MastError>;

#[derive(Debug, Error)]
pub enum MastError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("service is disabled: {0}")]
    ServiceDisabled(String),

    #[error("egress forbidden: {0}")]
    EgressForbidden(String),

    #[error("step-up authentication required: {0}")]
    StepUpRequired(String),

    #[error("vault is locked: {0}")]
    VaultLocked(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    /// MAST could not authenticate to an upstream: its Credential is missing, expired,
    /// unusable or was refused. Never an authentication failure of the caller.
    #[error("upstream authentication failed: {0}")]
    UpstreamAuth(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl MastError {
    pub fn api_code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::ServiceDisabled(_) => "service_disabled",
            Self::EgressForbidden(_) => "egress_forbidden",
            Self::StepUpRequired(_) => "step_up_required",
            Self::VaultLocked(_) => "vault_locked",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Validation(_) => "validation_error",
            Self::RateLimited(_) => "rate_limited",
            Self::UpstreamAuth(_) => "upstream_auth_failed",
            Self::Crypto(_) | Self::Storage(_) | Self::Upstream(_) | Self::Internal(_) => {
                "internal_error"
            }
        }
    }
}
