pub mod call_args;
pub mod canonical;
pub mod crypto_types;
pub mod domain;
pub mod error;
pub mod hashing;
pub mod id;
pub mod secret;

pub use call_args::{
    CallArgs, CallArgsLimit, MAX_CALL_ARGS_BYTES, MAX_CALL_ARGS_DEPTH, MAX_CALL_ARGS_NODES,
    canonical_call_json_string,
};
pub use canonical::canonical_json_string;
pub use crypto_types::{
    CryptoSuiteId, EncryptedEnvelope, UnmatchedHostPolicy, VaultLockPolicy, WrapperKind,
};
pub use domain::*;
pub use error::{MastError, MastResult};
pub use hashing::{
    AUDIT_GENESIS_PREV_HASH, AUDIT_HASH_LEN, compute_audit_event_hash, compute_call_hash,
    grant_plan_digest, grant_revision, lease_capability_key, service_revision,
};
pub use id::*;
pub use secret::{
    ACTION_TOKEN_PREFIX, AGENT_TOKEN_PREFIX, CREDENTIAL_PREFIXES, INVITE_TOKEN_PREFIX,
    PQ_SECRET_KEY_PREFIX, SecretBytes, SecretString,
};

/// Current UTC timestamp in Unix milliseconds.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
