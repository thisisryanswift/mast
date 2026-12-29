//! The exact arguments of an Approval Request, sealed at rest.
//!
//! They are sealed with the host key rather than the Vault Key, so that an approver can read
//! what they are about to approve before unlocking a `ram_locked` Vault.

use std::fmt;

use mast_core::{
    ApprovalRequest, ApprovalRequestId, MastError, MastResult, SecretBytes, canonical_json_string,
    compute_call_hash,
};
use mast_crypto::Key256;
use serde_json::Value;
use subtle::ConstantTimeEq;

/// Largest canonical JSON of a call that can be put up for approval. Longer calls are refused
/// instead of being shown incomplete.
pub const MAX_FULL_ARGS_BYTES: usize = 2 * 1024 * 1024;

const AAD_DOMAIN: &[u8] = b"mast.approval_full_args.v1";
const KEK_VERSION: u32 = 1;

/// Arguments that were checked against their Approval Request's `call_hash`. Never log them.
pub struct ExactArgs {
    pub value: Value,
    /// The very text that `call_hash` covers.
    pub canonical_json: String,
}

impl fmt::Debug for ExactArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExactArgs([REDACTED])")
    }
}

/// Every part is length-prefixed, so no two requests share an AAD.
fn aad(approval_id: &ApprovalRequestId, call_hash: &[u8]) -> Vec<u8> {
    let mut aad = Vec::new();
    for part in [AAD_DOMAIN, approval_id.as_str().as_bytes(), call_hash] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// Seals `canonical_args` for `approval_requests.full_args_enc`.
pub fn seal_full_args(
    host_key: &Key256,
    approval_id: &ApprovalRequestId,
    call_hash: &[u8],
    canonical_args: &str,
) -> MastResult<SecretBytes> {
    if canonical_args.len() > MAX_FULL_ARGS_BYTES {
        return Err(MastError::Validation(
            "arguments are too large for approval".into(),
        ));
    }
    mast_crypto::encrypt_blob(
        host_key,
        &aad(approval_id, call_hash),
        KEK_VERSION,
        canonical_args.as_bytes(),
    )
    .map(SecretBytes::new)
}

/// Opens the exact arguments of `approval` and checks that its `call_hash` covers them.
/// `Ok(None)` if none are stored; an error if they do not decrypt or do not match.
pub fn open_full_args(
    host_key: &Key256,
    approval: &ApprovalRequest,
) -> MastResult<Option<ExactArgs>> {
    let Some(sealed) = &approval.full_args_enc else {
        return Ok(None);
    };
    let failed = || {
        MastError::Internal(format!(
            "stored arguments of approval request {} failed their integrity check",
            approval.id
        ))
    };
    let plaintext = mast_crypto::decrypt_blob(
        host_key,
        &aad(&approval.id, &approval.call_hash),
        sealed.expose_secret(),
    )
    .map_err(|_| failed())?;
    let value: Value = serde_json::from_slice(plaintext.expose_secret()).map_err(|_| failed())?;
    let call_hash = compute_call_hash(
        approval.agent_id.as_str(),
        approval.service_id.as_str(),
        &approval.capability,
        &value,
    );
    if !bool::from(call_hash.ct_eq(&approval.call_hash)) {
        return Err(failed());
    }
    Ok(Some(ExactArgs {
        canonical_json: canonical_json_string(&value),
        value,
    }))
}
