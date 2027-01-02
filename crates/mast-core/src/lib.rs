pub mod audit;
pub mod call_args;
pub mod canonical;
pub mod capability_pattern;
pub mod channel_target;
pub mod crypto_types;
pub mod domain;
pub mod error;
pub mod hashing;
pub mod id;
pub mod scrubber;
#[cfg(test)]
mod scrubber_tests;
pub mod secret;

pub use audit::{
    AgentRoute, AuditRecord, CallOutcome, CallRecord, CallTarget, CapabilityKind, CatalogChanges,
    GrantEdit, LoginFactor, LoginMethod, MfaFailure, MfaVerification, NotificationFailure,
    OAuthCallback, RecoveryCodeUse, RotatedCredential, StepUpChallenge, StepUpMethod,
};
pub use call_args::{
    CallArgs, CallArgsLimit, MAX_CALL_ARGS_BYTES, MAX_CALL_ARGS_DEPTH, MAX_CALL_ARGS_NODES,
    canonical_call_json_string,
};
pub use canonical::canonical_json_string;
pub use channel_target::ChannelTargetPreview;
pub use crypto_types::{
    AuditCheckpointKind, AuditSignatureSuiteId, CryptoSuiteId, EncryptedEnvelope,
    UnmatchedHostPolicy, VaultLockPolicy, WrapperKind,
};
pub use domain::*;
pub use error::{MastError, MastResult};
pub use hashing::{
    AUDIT_GENESIS_PREV_HASH, AUDIT_HASH_LEN, compute_audit_event_hash, compute_call_hash,
    grant_plan_digest, grant_revision, lease_capability_key, oauth_client_identity_fingerprint,
    service_revision,
};
pub use id::*;
pub use scrubber::{OidcProviderId, Scrubbed, sanitize_token_label, sanitize_token_prefix};
pub use secret::{
    ACTION_TOKEN_PREFIX, AGENT_TOKEN_PREFIX, AUDIT_SIGNING_SECRET_KEY_PREFIX, CREDENTIAL_PREFIXES,
    INVITE_TOKEN_PREFIX, PQ_SECRET_KEY_PREFIX, SecretBytes, SecretString,
};

/// Fewest characters (not bytes) in a User's password or a Vault's master password. The Web UI
/// has its own copy, which `contractParity.test.ts` compares with this one.
pub const MIN_PASSWORD_CHARS: usize = 12;

/// Current UTC timestamp in Unix milliseconds.
///
/// # Panics
///
/// If the system clock is before 1970 or beyond `i64` milliseconds. Expiry checks compare
/// against this value, so carrying on with a wrong one could accept expired records.
pub fn now_ms() -> i64 {
    unix_millis(std::time::SystemTime::now()).expect("system clock is outside the supported range")
}

/// Whole milliseconds from the Unix epoch to `time`, or `None` if `time` is before the epoch
/// or the count does not fit.
fn unix_millis(time: std::time::SystemTime) -> Option<i64> {
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(since.as_millis()).ok()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::unix_millis;

    #[test]
    fn a_clock_before_the_epoch_has_no_timestamp() {
        assert_eq!(unix_millis(UNIX_EPOCH - Duration::from_nanos(1)), None);
        assert_eq!(unix_millis(UNIX_EPOCH - Duration::from_secs(60)), None);
    }

    #[test]
    fn the_epoch_is_zero() {
        assert_eq!(unix_millis(UNIX_EPOCH), Some(0));
    }

    #[test]
    fn later_times_count_whole_milliseconds() {
        // 2001-09-09T01:46:40.123999Z
        let time = UNIX_EPOCH + Duration::new(1_000_000_000, 123_999_000);
        assert_eq!(unix_millis(time), Some(1_000_000_000_123));
    }

    #[test]
    fn a_clock_beyond_i64_milliseconds_has_no_timestamp() {
        let last = UNIX_EPOCH + Duration::from_millis(9_223_372_036_854_775_807);
        assert_eq!(unix_millis(last), Some(i64::MAX));
        assert_eq!(unix_millis(last + Duration::from_millis(1)), None);
    }
}
