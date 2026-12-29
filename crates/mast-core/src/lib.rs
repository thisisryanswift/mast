use std::time::{SystemTime, UNIX_EPOCH};

pub mod canonical;
pub mod crypto_types;
pub mod domain;
pub mod error;
pub mod hashing;
pub mod id;
pub mod secret;

pub use canonical::canonical_json_string;
pub use crypto_types::{
    CryptoSuiteId, EncryptedEnvelope, UnmatchedHostPolicy, VaultLockPolicy, WrapperKind,
};
pub use domain::*;
pub use error::{MastError, MastResult};
pub use hashing::{
    AUDIT_GENESIS_PREV_HASH, AUDIT_HASH_LEN, compute_audit_event_hash, compute_call_hash,
    grant_plan_digest, grant_revision, service_revision,
};
pub use id::*;
pub use secret::{SecretBytes, SecretString};

/// Current UTC timestamp in Unix milliseconds.
pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    }
}
