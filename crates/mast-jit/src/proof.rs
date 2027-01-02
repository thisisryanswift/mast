//! Ephemeral WebAuthn Passkey approval proofs (`X-MAST-Approval-Proof`, `mast.approval-proof.v1`).
//!
//! Sealed with the host key under an AAD binding `(approval_id, call_hash)` while awaiting
//! single-use consumption, and cleared to `NULL` inside the same `BEGIN IMMEDIATE` transaction
//! that consumes the Lease (or on expiry / revocation).

use std::fmt;

use mast_core::{
    ApprovalRequestId, MastError, MastResult, SecretBytes, SecretString, canonical_json_string,
};
use mast_crypto::Key256;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub const APPROVAL_PROOF_DOMAIN: &str = "mast.approval-proof.v1";
pub const APPROVAL_PROOF_VERSION: u8 = 1;
pub const APPROVAL_PROOF_HEADER: &str = "x-mast-approval-proof";

const AAD_DOMAIN: &[u8] = b"mast.approval_proof_envelope.v1";
const KEK_VERSION: u32 = 1;

/// Canonical inputs bound into the deterministic SHA-256 WebAuthn challenge for `once_passkey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalProofChallenge {
    pub v: u8,
    pub domain: String,
    pub aud: String,
    pub approval_id: String,
    pub expires_at: i64,
    pub capability: String,
    pub call_hash: String,
}

impl ApprovalProofChallenge {
    pub fn new(
        aud: impl Into<String>,
        approval_id: &ApprovalRequestId,
        expires_at: i64,
        capability: impl Into<String>,
        call_hash_bytes: &[u8],
    ) -> Self {
        Self {
            v: APPROVAL_PROOF_VERSION,
            domain: APPROVAL_PROOF_DOMAIN.to_owned(),
            aud: aud.into(),
            approval_id: approval_id.as_str().to_owned(),
            expires_at,
            capability: capability.into(),
            call_hash: hex::encode(call_hash_bytes),
        }
    }

    /// RFC 8785 canonical JSON string signed via SHA-256 as the WebAuthn challenge.
    pub fn canonical_json(&self) -> String {
        canonical_json_string(&json!({
            "v": self.v,
            "domain": self.domain,
            "aud": self.aud,
            "approval_id": self.approval_id,
            "expires_at": self.expires_at,
            "capability": self.capability,
            "call_hash": self.call_hash,
        }))
    }

    /// Deterministic 32-byte WebAuthn challenge (`SHA-256` of [`Self::canonical_json`]).
    pub fn challenge_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_json().as_bytes()).into()
    }
}

/// Wire JSON payload base64url-encoded inside `X-MAST-Approval-Proof`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ApprovalProofEnvelope {
    pub v: u8,
    pub domain: String,
    pub aud: String,
    pub approval_id: String,
    pub expires_at: i64,
    pub capability: String,
    pub call_hash: String,
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

impl fmt::Debug for ApprovalProofEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovalProofEnvelope([REDACTED])")
    }
}

/// Single-use proof opened upon Lease consumption, ready to forward on `X-MAST-Approval-Proof`.
#[derive(Clone)]
pub struct VerifiedApprovalProof {
    pub aud: String,
    pub expires_at: i64,
    pub header_value: SecretString,
}

impl fmt::Debug for VerifiedApprovalProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedApprovalProof")
            .field("aud", &self.aud)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct SealedProofPayload {
    aud: String,
    expires_at: i64,
    header_value: String,
}

fn aad(approval_id: &ApprovalRequestId, call_hash: &[u8]) -> Vec<u8> {
    let mut aad = Vec::new();
    for part in [AAD_DOMAIN, approval_id.as_str().as_bytes(), call_hash] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// Seals a base64url-encoded `X-MAST-Approval-Proof` for ephemeral storage on `approval_requests`.
pub fn seal_approval_proof(
    host_key: &Key256,
    approval_id: &ApprovalRequestId,
    call_hash: &[u8],
    aud: &str,
    expires_at: i64,
    header_value: &str,
) -> MastResult<SecretBytes> {
    let payload = SealedProofPayload {
        aud: aud.to_owned(),
        expires_at,
        header_value: header_value.to_owned(),
    };
    let bytes = SecretBytes::new(
        serde_json::to_vec(&payload)
            .map_err(|_| MastError::Internal("failed to serialize approval proof".into()))?,
    );
    mast_crypto::encrypt_blob(
        host_key,
        &aad(approval_id, call_hash),
        KEK_VERSION,
        bytes.expose_secret(),
    )
    .map(SecretBytes::new)
}

/// Opens a sealed proof on single-use Lease consumption and verifies it has not expired.
pub fn open_approval_proof(
    host_key: &Key256,
    approval_id: &ApprovalRequestId,
    call_hash: &[u8],
    sealed: &SecretBytes,
    now_ms: i64,
) -> MastResult<VerifiedApprovalProof> {
    let failed = || {
        MastError::Internal(format!(
            "stored approval proof of approval request {approval_id} failed its integrity check"
        ))
    };
    let plaintext = mast_crypto::decrypt_blob(
        host_key,
        &aad(approval_id, call_hash),
        sealed.expose_secret(),
    )
    .map_err(|_| failed())?;
    let payload: SealedProofPayload =
        serde_json::from_slice(plaintext.expose_secret()).map_err(|_| failed())?;
    if payload.expires_at <= now_ms {
        return Err(MastError::Forbidden(
            "Passkey approval proof has expired".into(),
        ));
    }
    Ok(VerifiedApprovalProof {
        aud: payload.aud,
        expires_at: payload.expires_at,
        header_value: SecretString::new(payload.header_value),
    })
}
