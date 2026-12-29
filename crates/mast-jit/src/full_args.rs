//! The exact call of an Approval Request, sealed at rest.
//!
//! It is sealed with the host key rather than the Vault Key, so that an approver can read what
//! they are about to approve before unlocking a `ram_locked` Vault. That includes the exact
//! capability: for a resource it holds the whole URI, and the request itself only stores a safe
//! form of it.

use std::fmt;

use mast_core::{ApprovalRequest, ApprovalRequestId, CallArgs, MastError, MastResult, SecretBytes};
use mast_crypto::Key256;
use subtle::ConstantTimeEq;

/// Version 1 did not include the capability.
const AAD_DOMAIN: &[u8] = b"mast.approval_full_args.v2";
const KEK_VERSION: u32 = 1;

/// A call that was checked against the `call_hash` of its Approval Request.
#[derive(Clone)]
pub struct ExactCall {
    pub capability: String,
    pub args: CallArgs,
}

impl fmt::Debug for ExactCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExactCall([REDACTED])")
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

/// Seals a call for `approval_requests.full_args_enc`. `canonical_args` is its
/// [`CallArgs::canonical_json`].
pub fn seal_call(
    host_key: &Key256,
    approval_id: &ApprovalRequestId,
    call_hash: &[u8],
    capability: &str,
    canonical_args: &str,
) -> MastResult<SecretBytes> {
    // The capability with its length first, then the arguments.
    let mut plaintext = Vec::with_capacity(8 + capability.len() + canonical_args.len());
    plaintext.extend_from_slice(&(capability.len() as u64).to_be_bytes());
    plaintext.extend_from_slice(capability.as_bytes());
    plaintext.extend_from_slice(canonical_args.as_bytes());
    let plaintext = SecretBytes::new(plaintext);
    mast_crypto::encrypt_blob(
        host_key,
        &aad(approval_id, call_hash),
        KEK_VERSION,
        plaintext.expose_secret(),
    )
    .map(SecretBytes::new)
}

fn split_call(plaintext: &[u8]) -> Option<ExactCall> {
    let (length, rest) = plaintext.split_first_chunk::<8>()?;
    let length = usize::try_from(u64::from_be_bytes(*length)).ok()?;
    let (capability, args) = rest.split_at_checked(length)?;
    Some(ExactCall {
        capability: std::str::from_utf8(capability).ok()?.to_owned(),
        args: CallArgs::new(serde_json::from_slice(args).ok()?),
    })
}

/// Opens the exact call of `approval` and checks that its `call_hash` covers it. `Ok(None)` if
/// none is stored; an error if it does not decrypt or does not match.
pub fn open_call(host_key: &Key256, approval: &ApprovalRequest) -> MastResult<Option<ExactCall>> {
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
    let call = split_call(plaintext.expose_secret()).ok_or_else(failed)?;
    let call_hash = call
        .args
        .hash(
            approval.agent_id.as_str(),
            approval.service_id.as_str(),
            &call.capability,
        )
        .map_err(|_| failed())?;
    if !bool::from(call_hash.ct_eq(&approval.call_hash)) {
        return Err(failed());
    }
    Ok(Some(call))
}
