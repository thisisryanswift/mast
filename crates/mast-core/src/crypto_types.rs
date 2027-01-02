use serde::{Deserialize, Serialize};
use std::fmt;

/// Versioned cryptographic suite identifiers for strict crypto-agility (ADR 0002).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CryptoSuiteId {
    #[serde(rename = "xchacha20poly1305-v1")]
    XChaCha20Poly1305V1,
    #[serde(rename = "argon2id-xchacha20poly1305-v1")]
    Argon2idXChaCha20Poly1305V1,
    #[serde(rename = "host-sealed-xchacha20poly1305-v1")]
    HostSealedXChaCha20Poly1305V1,
    #[serde(rename = "mlkem768-x25519-xchacha20poly1305-v1")]
    MlKem768X25519XChaCha20Poly1305V1,
}

impl CryptoSuiteId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305V1 => "xchacha20poly1305-v1",
            Self::Argon2idXChaCha20Poly1305V1 => "argon2id-xchacha20poly1305-v1",
            Self::HostSealedXChaCha20Poly1305V1 => "host-sealed-xchacha20poly1305-v1",
            Self::MlKem768X25519XChaCha20Poly1305V1 => "mlkem768-x25519-xchacha20poly1305-v1",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "xchacha20poly1305-v1" => Some(Self::XChaCha20Poly1305V1),
            "argon2id-xchacha20poly1305-v1" => Some(Self::Argon2idXChaCha20Poly1305V1),
            "host-sealed-xchacha20poly1305-v1" => Some(Self::HostSealedXChaCha20Poly1305V1),
            "mlkem768-x25519-xchacha20poly1305-v1" => Some(Self::MlKem768X25519XChaCha20Poly1305V1),
            _ => None,
        }
    }
}

impl fmt::Display for CryptoSuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Versioned hybrid signature suite identifiers for MAST-owned audit checkpoints (ADR 0002).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuditSignatureSuiteId {
    #[serde(rename = "ed25519-mldsa65-v1")]
    Ed25519MlDsa65V1,
}

impl AuditSignatureSuiteId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519MlDsa65V1 => "ed25519-mldsa65-v1",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ed25519-mldsa65-v1" => Some(Self::Ed25519MlDsa65V1),
            _ => None,
        }
    }
}

impl fmt::Display for AuditSignatureSuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scope of a signed audit checkpoint (`live` chain head vs pruned `archive` segment).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCheckpointKind {
    Live,
    Archive,
}

impl AuditCheckpointKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Archive => "archive",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "live" => Some(Self::Live),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }
}

impl fmt::Display for AuditCheckpointKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Versioned encrypted envelope serialized into SQLite BLOB columns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub v: u16,
    pub suite_id: CryptoSuiteId,
    pub kek_version: u32,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Per-Vault unseal policy (ADR 0002).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultLockPolicy {
    AutoUnlock,
    RamLocked,
}

impl VaultLockPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AutoUnlock => "auto_unlock",
            Self::RamLocked => "ram_locked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto_unlock" => Some(Self::AutoUnlock),
            "ram_locked" => Some(Self::RamLocked),
            _ => None,
        }
    }
}

/// Key wrapper mechanism stored in `vault_key_wrappers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrapperKind {
    HostSealed,
    MasterPassword,
    PqRecovery,
    UserPqWrapped,
}

impl WrapperKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HostSealed => "host_sealed",
            Self::MasterPassword => "master_password",
            Self::PqRecovery => "pq_recovery",
            Self::UserPqWrapped => "user_pq_wrapped",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "host_sealed" => Some(Self::HostSealed),
            "master_password" => Some(Self::MasterPassword),
            "pq_recovery" => Some(Self::PqRecovery),
            "user_pq_wrapped" => Some(Self::UserPqWrapped),
            _ => None,
        }
    }
}

/// Per-Vault unmatched host handling for the explicit CONNECT / HTTP proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmatchedHostPolicy {
    #[default]
    Deny,
    Passthrough,
}

impl UnmatchedHostPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Passthrough => "passthrough",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "deny" => Some(Self::Deny),
            "passthrough" => Some(Self::Passthrough),
            _ => None,
        }
    }
}
