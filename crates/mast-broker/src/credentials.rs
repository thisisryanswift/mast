use mast_core::*;
use mast_crypto::{EnvelopeAad, SealedRecord, VaultKeyRing, decrypt_record, encrypt_record};
use mast_store::Store;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

fn aad(credential: &Credential) -> MastResult<EnvelopeAad<'_>> {
    // Match mast-mcp's stable Credential slot identity, including existing static Credentials.
    Ok(EnvelopeAad {
        schema_v: 1,
        suite_id: credential.suite_id.clone(),
        vault_id: credential.vault_id.as_str(),
        record_id: credential.service_id.as_str(),
        key_version: u32::try_from(credential.key_version)
            .map_err(|_| MastError::Crypto("invalid Credential key version".into()))?,
        field: credential.credential_kind.as_str(),
    })
}

pub(crate) async fn write(
    store: &impl Store,
    keyring: &VaultKeyRing,
    service: &Service,
    kind: CredentialKind,
    payload: &impl Serialize,
    now_ms: i64,
) -> MastResult<CredentialId> {
    let vault = store
        .get_vault_by_id(&service.vault_id)
        .await?
        .ok_or_else(|| MastError::NotFound("Vault".into()))?;
    let key = keyring.get(&vault.id)?;
    let mut credential = Credential {
        id: CredentialId::new(),
        vault_id: vault.id,
        service_id: service.id.clone(),
        credential_kind: kind,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: vault.kek_version,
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
    let sealed = encrypt_record(&key, &aad(&credential)?, &plaintext)?;
    credential.wrapped_dek = sealed.wrapped_dek;
    credential.ciphertext = sealed.ciphertext;
    Ok(store.upsert_credential(&credential).await?.id)
}

pub(crate) async fn find(
    store: &impl Store,
    service: &Service,
    kind: CredentialKind,
) -> MastResult<Credential> {
    store
        .get_credential_for_service(&service.id, kind)
        .await?
        .filter(|row| {
            row.vault_id == service.vault_id
                && row.service_id == service.id
                && row.credential_kind == kind
        })
        .ok_or_else(|| MastError::Unauthorized("missing Credential".into()))
}

pub(crate) fn read<T: DeserializeOwned>(
    keyring: &VaultKeyRing,
    mut credential: Credential,
    now_ms: i64,
) -> MastResult<T> {
    let key = keyring.get(&credential.vault_id)?;
    if credential.expires_at.is_some_and(|expiry| expiry <= now_ms) {
        return Err(MastError::Unauthorized("expired Credential".into()));
    }
    let envelope = SealedRecord {
        wrapped_dek: std::mem::take(&mut credential.wrapped_dek),
        ciphertext: std::mem::take(&mut credential.ciphertext),
    };
    let plaintext = decrypt_record(&key, &aad(&credential)?, &envelope)?;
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
