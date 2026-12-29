//! The exact arguments of an Approval Request, sealed at rest.
//!
//! They are sealed with the host key rather than the Vault Key, so that an approver can read
//! what they are about to approve before unlocking a `ram_locked` Vault.

use mast_core::{ApprovalRequest, ApprovalRequestId, CallArgs, MastError, MastResult, SecretBytes};
use mast_crypto::Key256;
use subtle::ConstantTimeEq;

const AAD_DOMAIN: &[u8] = b"mast.approval_full_args.v1";
const KEK_VERSION: u32 = 1;

/// Every part is length-prefixed, so no two requests share an AAD.
fn aad(approval_id: &ApprovalRequestId, call_hash: &[u8]) -> Vec<u8> {
    let mut aad = Vec::new();
    for part in [AAD_DOMAIN, approval_id.as_str().as_bytes(), call_hash] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// Seals `canonical_args` ([`CallArgs::canonical_json`]) for `approval_requests.full_args_enc`.
pub fn seal_full_args(
    host_key: &Key256,
    approval_id: &ApprovalRequestId,
    call_hash: &[u8],
    canonical_args: &str,
) -> MastResult<SecretBytes> {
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
) -> MastResult<Option<CallArgs>> {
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
    let args = serde_json::from_slice(plaintext.expose_secret())
        .map(CallArgs::new)
        .map_err(|_| failed())?;
    let call_hash = args.hash(
        approval.agent_id.as_str(),
        approval.service_id.as_str(),
        &approval.capability,
    );
    if !bool::from(call_hash.ct_eq(&approval.call_hash)) || args.canonical_json().is_err() {
        return Err(failed());
    }
    Ok(Some(args))
}
