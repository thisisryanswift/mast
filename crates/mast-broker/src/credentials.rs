use mast_core::*;
use mast_crypto::{EnvelopeAad, SealedRecord, VaultKeyRing, decrypt_record, encrypt_record};
use mast_store::Store;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub(crate) async fn write(
    store: &impl Store,
    keyring: &VaultKeyRing,
    service: &Service,
    kind: CredentialKind,
    payload: &impl Serialize,
    now_ms: i64,
) -> MastResult<CredentialId> {
    let key = keyring.get(&service.vault_id)?;
    let mut credential = Credential {
        id: CredentialId::new(),
        vault_id: service.vault_id.clone(),
        service_id: service.id.clone(),
        credential_kind: kind,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: key.kek_version,
        wrapped_dek: vec![],
        ciphertext: vec![],
        expires_at: None,
        created_at: now_ms,
        updated_at: now_ms,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|_| MastError::Crypto("Credential encoding failed".into()))?,
    );
    let sealed = encrypt_record(&key, &EnvelopeAad::for_credential(&credential)?, &plaintext)?;
    credential.wrapped_dek = sealed.wrapped_dek;
    credential.ciphertext = sealed.ciphertext;
    Ok(store
        .upsert_credential(&credential, service.upstream_url.as_deref())
        .await?
        .id)
}

pub(crate) async fn find(
    store: &impl Store,
    service: &Service,
    kind: CredentialKind,
) -> MastResult<Credential> {
    store
        .get_credential_for_service(service, kind)
        .await?
        .filter(|row| {
            row.vault_id == service.vault_id
                && row.service_id == service.id
                && row.credential_kind == kind
        })
        .ok_or_else(|| MastError::UpstreamAuth("missing Credential".into()))
}

pub(crate) fn read<T: DeserializeOwned>(
    keyring: &VaultKeyRing,
    mut credential: Credential,
    now_ms: i64,
) -> MastResult<T> {
    let key = keyring.get_version(&credential.vault_id, credential.key_version)?;
    if credential.expires_at.is_some_and(|expiry| expiry <= now_ms) {
        return Err(MastError::UpstreamAuth("expired Credential".into()));
    }
    let envelope = SealedRecord {
        wrapped_dek: std::mem::take(&mut credential.wrapped_dek),
        ciphertext: std::mem::take(&mut credential.ciphertext),
    };
    let plaintext = decrypt_record(&key, &EnvelopeAad::for_credential(&credential)?, &envelope)?;
    serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| MastError::Crypto("invalid Credential payload".into()))
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(i64::MAX)
}
