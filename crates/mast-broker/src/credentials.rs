//! What a broker requires of a Credential before it uses one.

use mast_access::credential::CredentialSlots;
use mast_core::*;
use mast_store::Store;
use serde::de::DeserializeOwned;

/// The Credential to use, still sealed, so that a refusal to open it can be audited with its ID.
pub(crate) async fn find(
    slots: &CredentialSlots<impl Store>,
    service: &Service,
    kind: CredentialKind,
) -> MastResult<Credential> {
    slots
        .find(service, kind)
        .await?
        .ok_or_else(|| MastError::UpstreamAuth("missing Credential".into()))
}

pub(crate) fn read<T: DeserializeOwned>(
    slots: &CredentialSlots<impl Store>,
    credential: &Credential,
    now_ms: i64,
) -> MastResult<T> {
    let payload = slots.open(credential)?;
    if credential.expires_at.is_some_and(|expiry| expiry <= now_ms) {
        return Err(MastError::UpstreamAuth("expired Credential".into()));
    }
    Ok(payload)
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(i64::MAX)
}
