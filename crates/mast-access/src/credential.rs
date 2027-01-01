//! The encrypted Credential slots of a Service.
//!
//! A Service has one slot per [`CredentialKind`]. This module alone seals, opens and writes
//! them, so every surface binds a Credential to its slot the same way and one lock per
//! Service covers all of them. What a payload means is up to the caller.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use mast_core::{
    Credential, CredentialId, CredentialKind, CryptoSuiteId, MastError, MastResult, SecretBytes,
    Service, ServiceId, UserId,
};
use mast_crypto::{
    EnvelopeAad, SealedRecord, VaultKeyRing, VersionedVaultKey, decrypt_record, encrypt_record,
};
use mast_store::{EventFor, Store};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

const ROTATION_RETRIES: u32 = 20;
const ROTATION_RETRY_DELAY: Duration = Duration::from_millis(25);

type ServiceLock = AsyncMutex<()>;

/// Proof of holding [`CredentialSlots::lock`] for one Service.
pub struct CredentialGuard {
    service_id: ServiceId,
    lock: OwnedMutexGuard<()>,
}

/// Share one instance per Store: the locks exclude only users of the same instance.
pub struct CredentialSlots<S: ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    locks: Mutex<HashMap<ServiceId, Weak<ServiceLock>>>,
}

impl<S: Store + ?Sized> CredentialSlots<S> {
    pub fn new(store: Arc<S>, keyring: Arc<VaultKeyRing>) -> Self {
        Self {
            store,
            keyring,
            locks: Mutex::default(),
        }
    }

    /// Excludes Credential writes, token refreshes and OAuth callbacks for a Service. Hold it
    /// across every read-modify-write of the Service row, so that no edit writes back an
    /// endpoint, or keeps a Credential, that another one just replaced. Not reentrant.
    pub async fn lock(&self, id: &ServiceId) -> CredentialGuard {
        let lock = {
            let mut locks = self.locks();
            locks.retain(|_, lock| lock.strong_count() != 0);
            locks.get(id).and_then(Weak::upgrade).unwrap_or_else(|| {
                let lock = Arc::new(ServiceLock::default());
                locks.insert(id.clone(), Arc::downgrade(&lock));
                lock
            })
        };
        CredentialGuard {
            service_id: id.clone(),
            lock: lock.lock_owned().await,
        }
    }

    /// Fails unless `guard` is this instance's lock for the Service `id`.
    pub fn require_locked(&self, guard: &CredentialGuard, id: &ServiceId) -> MastResult<()> {
        let held = OwnedMutexGuard::mutex(&guard.lock);
        let ours = self.locks().get(id).and_then(Weak::upgrade);
        if guard.service_id != *id || !ours.is_some_and(|lock| Arc::ptr_eq(&lock, held)) {
            return Err(MastError::Internal("Wrong Service lock".into()));
        }
        Ok(())
    }

    /// The Credential in a slot, still sealed. Needs no unlocked Vault, so a caller can name
    /// the Credential in an Audit Event even if [`Self::open`] fails.
    pub async fn find(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<Credential>> {
        let found = self.store.get_credential_for_service(service, kind).await?;
        if found.as_ref().is_some_and(|credential| {
            credential.vault_id != service.vault_id
                || credential.service_id != service.id
                || credential.credential_kind != kind
        }) {
            return Err(MastError::Crypto("Credential binding mismatch".into()));
        }
        Ok(found)
    }

    /// Decrypts a Credential, whether it has expired or not.
    pub fn open<T: DeserializeOwned>(&self, credential: &Credential) -> MastResult<T> {
        let key = self
            .keyring
            .get_version(&credential.vault_id, credential.key_version)?;
        unseal(&key, credential)
    }

    /// [`Self::find`] and [`Self::open`]. A locked Vault is reported before an empty slot.
    pub async fn load<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<(Credential, T)>> {
        self.keyring.get(&service.vault_id)?;
        let Some(credential) = self.find(service, kind).await? else {
            return Ok(None);
        };
        let payload = self.open(&credential)?;
        Ok(Some((credential, payload)))
    }

    /// [`Self::load`] without restarting the Vault's idle timer. For management views, never
    /// for a brokered call.
    pub async fn peek<T: DeserializeOwned>(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<(Credential, T)>> {
        self.keyring.peek(&service.vault_id)?;
        let Some(credential) = self.find(service, kind).await? else {
            return Ok(None);
        };
        let payload = self.peek_sealed(&credential)?;
        Ok(Some((credential, payload)))
    }

    /// [`Self::open`] without restarting the Vault's idle timer, for a management view that has
    /// already read the Credential together with what it belongs to.
    pub fn peek_sealed<T: DeserializeOwned>(&self, credential: &Credential) -> MastResult<T> {
        let key = self
            .keyring
            .peek_version(&credential.vault_id, credential.key_version)?;
        unseal(&key, credential)
    }

    /// Seals a Credential without storing it, for a caller that writes it together with the
    /// Service in one transaction.
    pub fn seal<T: Serialize>(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        self.require_locked(guard, &service.id)?;
        let key = self.keyring.get(&service.vault_id)?;
        seal_with(&key, service, kind, &encode(payload)?, expires_at, now_ms)
    }

    /// Fills or replaces a slot. A replaced Credential keeps its ID and creation time. Fails
    /// with `Conflict` if the Service moved to another endpoint since `service` was read.
    pub async fn store<T: Serialize>(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
    ) -> MastResult<Credential> {
        self.require_locked(guard, &service.id)?;
        self.write(service, kind, payload, expires_at, now_ms, None)
            .await
    }

    /// [`Self::store`] for a Credential that `actor` obtained, in one transaction with the Audit
    /// Event about it. Fails with `Forbidden` if they may not edit the Service anymore.
    #[allow(clippy::too_many_arguments)]
    pub async fn store_with_audit<T: Serialize>(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
        actor: &UserId,
        audit_event: &EventFor<'_, Credential>,
    ) -> MastResult<Credential> {
        self.require_locked(guard, &service.id)?;
        let audited = Some((actor, audit_event));
        self.write(service, kind, payload, expires_at, now_ms, audited)
            .await
    }

    async fn write<T: Serialize>(
        &self,
        service: &Service,
        kind: CredentialKind,
        payload: &T,
        expires_at: Option<i64>,
        now_ms: i64,
        audited: Option<(&UserId, &EventFor<'_, Credential>)>,
    ) -> MastResult<Credential> {
        let plaintext = encode(payload)?;
        let url = service.upstream_url.as_deref();
        let mut retries = ROTATION_RETRIES;
        loop {
            let key = self.keyring.get(&service.vault_id)?;
            let credential = seal_with(&key, service, kind, &plaintext, expires_at, now_ms)?;
            let stored = match audited {
                None => self.store.upsert_credential(&credential, url).await,
                Some((actor, event)) => {
                    self.store
                        .upsert_credential_with_audit(&credential, url, actor, event)
                        .await
                }
            };
            match stored {
                // The upstream may already have invalidated the previous refresh token, so
                // wait out a rotation instead of dropping its replacement.
                Err(MastError::Conflict(_))
                    if retries > 0 && self.vault_key_version(service).await? != key.kek_version =>
                {
                    retries -= 1;
                    tokio::time::sleep(ROTATION_RETRY_DELAY).await;
                }
                result => return result,
            }
        }
    }

    async fn vault_key_version(&self, service: &Service) -> MastResult<i64> {
        self.store
            .get_vault_by_id(&service.vault_id)
            .await?
            .map(|vault| vault.kek_version)
            .ok_or_else(|| MastError::NotFound("Vault".into()))
    }

    fn locks(&self) -> MutexGuard<'_, HashMap<ServiceId, Weak<ServiceLock>>> {
        self.locks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The version comes from the key, not the Vault row: they briefly differ while a rotation is
/// being published.
fn seal_with(
    key: &VersionedVaultKey,
    service: &Service,
    kind: CredentialKind,
    plaintext: &SecretBytes,
    expires_at: Option<i64>,
    now_ms: i64,
) -> MastResult<Credential> {
    let mut credential = Credential {
        id: CredentialId::new(),
        vault_id: service.vault_id.clone(),
        service_id: service.id.clone(),
        credential_kind: kind,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: key.kek_version,
        wrapped_dek: Vec::new(),
        ciphertext: Vec::new(),
        expires_at,
        created_at: now_ms,
        updated_at: now_ms,
    };
    let sealed = encrypt_record(
        key,
        &EnvelopeAad::for_credential(&credential)?,
        plaintext.expose_secret(),
    )?;
    credential.wrapped_dek = sealed.wrapped_dek;
    credential.ciphertext = sealed.ciphertext;
    Ok(credential)
}

fn unseal<T: DeserializeOwned>(key: &VersionedVaultKey, credential: &Credential) -> MastResult<T> {
    let sealed = SealedRecord {
        wrapped_dek: credential.wrapped_dek.clone(),
        ciphertext: credential.ciphertext.clone(),
    };
    let plaintext = decrypt_record(key, &EnvelopeAad::for_credential(credential)?, &sealed)?;
    // The parser's own error could quote the payload.
    serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| MastError::Crypto("Invalid stored Credential".into()))
}

fn encode<T: Serialize>(payload: &T) -> MastResult<SecretBytes> {
    serde_json::to_vec(payload)
        .map(SecretBytes::new)
        .map_err(|_| MastError::Crypto("Could not encode Credential".into()))
}
