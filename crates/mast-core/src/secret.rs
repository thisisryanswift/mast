use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroizing string wrapper that never prints its contents in Debug or Display.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Zeroizing byte-buffer wrapper that never prints its contents in Debug.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.0.len())
    }
}

/// Bearer token of an Agent.
pub const AGENT_TOKEN_PREFIX: &str = "mast_ag_";
/// Single-use token behind a notification button.
pub const ACTION_TOKEN_PREFIX: &str = "mast_act_";
/// Invite of a new User.
pub const INVITE_TOKEN_PREFIX: &str = "mast_inv_";
/// Secret half of a Recovery Kit or User keypair.
pub const PQ_SECRET_KEY_PREFIX: &str = "mast-pq1-sec-";
/// Secret half of a MAST audit checkpoint signing keypair.
pub const AUDIT_SIGNING_SECRET_KEY_PREFIX: &str = "mast-ask1-sec-";

/// How every credential begins that MAST itself hands out in a recognizable form. Text with any
/// of these is redacted, so a new kind of credential belongs here.
pub const CREDENTIAL_PREFIXES: [&str; 5] = [
    AGENT_TOKEN_PREFIX,
    ACTION_TOKEN_PREFIX,
    INVITE_TOKEN_PREFIX,
    PQ_SECRET_KEY_PREFIX,
    AUDIT_SIGNING_SECRET_KEY_PREFIX,
];
