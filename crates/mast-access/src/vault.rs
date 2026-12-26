//! Password unlock of `ram_locked` Vaults, in two steps:
//!
//! 1. [`VaultUnlocker::unwrap_key`] derives the Vault Key from a password. Argon2id takes
//!    a while, so it runs on a blocking thread and only a few run at once.
//! 2. [`VaultUnlocker::prepare`] confirms that no key rotation overtook step 1 and holds
//!    rotations off until the key is published or dropped.

use std::sync::Arc;

use mast_core::{
    MastError, MastResult, SecretString, UserId, UserPqKey, Vault, VaultId, VaultKeyWrapper,
    WrapperKind,
};
use mast_crypto::{
    Argon2KdfParams, Key256, VaultKeyRing, unseal_user_pq_secret, unwrap_vault_key_for_user_pq,
    unwrap_vault_key_with_password,
};
use mast_store::Store;
use tokio::sync::{Mutex, OwnedMutexGuard, Semaphore};

/// Why a password did not yield the Vault Key.
#[derive(Debug)]
pub enum UnlockError {
    WrongPassword,
    /// The Vault has no current key wrapper this User could open with any password.
    NoKeyWrapper,
    Other(MastError),
}

impl From<MastError> for UnlockError {
    fn from(error: MastError) -> Self {
        Self::Other(error)
    }
}

/// A Vault Key that is not in the keyring yet, with the version it belongs to.
#[derive(Debug)]
pub struct UnwrappedVaultKey {
    vault_id: VaultId,
    kek_version: i64,
    /// When unwrapped via a User's PQ keypair, records `(user_id, encrypted_secret_key)`
    /// so `prepare()` refuses publication if the account password changed mid-KDF.
    pq_seal: Option<(UserId, Vec<u8>)>,
    key: Key256,
}

impl UnwrappedVaultKey {
    /// `key` must have been unwrapped for exactly this `vault` row.
    pub fn new(vault: &Vault, key: Key256) -> Self {
        Self {
            vault_id: vault.id.clone(),
            kek_version: vault.kek_version,
            pq_seal: None,
            key,
        }
    }

    fn with_pq_seal(vault: &Vault, key: Key256, user_id: UserId, sealed: Vec<u8>) -> Self {
        Self {
            vault_id: vault.id.clone(),
            kek_version: vault.kek_version,
            pq_seal: Some((user_id, sealed)),
            key,
        }
    }
}

/// A verified Vault Key. No rotation can happen while this exists. Dropping it leaves the
/// Vault locked.
pub struct PendingUnlock {
    keyring: Arc<VaultKeyRing>,
    vault: Vault,
    key: Key256,
    _key_guard: OwnedMutexGuard<()>,
}

impl PendingUnlock {
    /// Unlocks the Vault, returning its current row.
    pub fn publish(self) -> Vault {
        self.keyring.unlock(&self.vault, self.key);
        self.vault
    }
}

/// The one way to unlock a Vault with a password, shared by `/vaults/{id}/unlock` and
/// Unlock & Approve.
pub struct VaultUnlocker<S: ?Sized> {
    keyring: Arc<VaultKeyRing>,
    kdf_permits: Arc<Semaphore>,
    key_lock: Arc<Mutex<()>>,
    store: Arc<S>,
}

impl<S: Store + ?Sized> VaultUnlocker<S> {
    /// `kdf_permits` limits concurrent password derivations process-wide. `key_lock` must
    /// be the lock held by Vault Key rotations.
    pub fn new(
        store: Arc<S>,
        keyring: Arc<VaultKeyRing>,
        kdf_permits: Arc<Semaphore>,
        key_lock: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            keyring,
            kdf_permits,
            key_lock,
            store,
        }
    }

    pub fn keyring(&self) -> &Arc<VaultKeyRing> {
        &self.keyring
    }

    /// Acquires the shared Vault Key / lock-transition guard.
    pub async fn acquire_key_lock(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.key_lock).lock_owned().await
    }

    /// Unwraps the Vault Key for `user_id`: with their account password if they have a
    /// `user_pq_wrapped` wrapper (it unseals their ML-KEM-768 + X25519 secret key), else
    /// with the legacy Vault master password.
    ///
    /// Only the Vault's owner may use the master password despite having their own
    /// wrapper. Other members were given individual access and never need a shared
    /// password (ADR-0006).
    pub async fn unwrap_key(
        &self,
        vault: &Vault,
        user_id: &UserId,
        password: &SecretString,
    ) -> Result<UnwrappedVaultKey, UnlockError> {
        let mut wrappers = self.store.list_vault_key_wrappers(&vault.id).await?;
        // A wrapper left over from another version holds a key that decrypts nothing.
        wrappers.retain(|w| w.kek_version == vault.kek_version);
        let member_wrapper = wrappers
            .iter()
            .find(|w| {
                w.wrapper_kind == WrapperKind::UserPqWrapped && w.user_id.as_ref() == Some(user_id)
            })
            .cloned();
        let pq_key = match &member_wrapper {
            Some(_) => self.store.get_user_pq_key(user_id).await?,
            None => None,
        };
        if member_wrapper.is_some() && user_id != &vault.owner_user_id {
            wrappers.clear();
        }
        wrappers.retain(|w| w.wrapper_kind == WrapperKind::MasterPassword);
        let member = member_wrapper.zip(pq_key);
        if member.is_none() && wrappers.is_empty() {
            return Err(UnlockError::NoKeyWrapper);
        }

        let permit = Arc::clone(&self.kdf_permits)
            .acquire_owned()
            .await
            .map_err(|_| MastError::Internal("password derivation unavailable".into()))?;
        let (row, password) = (vault.clone(), password.clone());
        let (key, pq_seal) = tokio::task::spawn_blocking(move || {
            // Held by the thread doing the work: a caller that goes away must not free
            // its slot while the derivation is still running.
            let _permit = permit;
            if let Some((wrapper, pq_key)) = member
                && let Some(key) =
                    unwrap_with_user_pq_key(&row, &pq_key, &wrapper.wrapped_vk, &password)
            {
                return Some((key, Some((pq_key.user_id, pq_key.encrypted_secret_key))));
            }
            unwrap_with_master_password(&row, &wrappers, &password).map(|key| (key, None))
        })
        .await
        .map_err(|_| MastError::Internal("password derivation failed".into()))?
        .ok_or(UnlockError::WrongPassword)?;
        Ok(match pq_seal {
            Some((uid, sealed)) => UnwrappedVaultKey::with_pq_seal(vault, key, uid, sealed),
            None => UnwrappedVaultKey::new(vault, key),
        })
    }

    /// Waits for any running rotation or password change, then checks that `unwrapped` is
    /// still valid (current `kek_version`, enabled User, and unchanged PQ seal).
    pub async fn prepare(&self, unwrapped: UnwrappedVaultKey) -> MastResult<PendingUnlock> {
        let key_guard = Arc::clone(&self.key_lock).lock_owned().await;
        if let Some((user_id, expected_sealed)) = &unwrapped.pq_seal {
            let enabled = self
                .store
                .get_user_by_id(user_id)
                .await?
                .is_some_and(|u| u.disabled_at.is_none());
            if !enabled {
                return Err(MastError::Unauthorized("Account is disabled".into()));
            }
            let current = self.store.get_user_pq_key(user_id).await?;
            if current
                .as_ref()
                .is_none_or(|k| k.encrypted_secret_key != *expected_sealed)
            {
                return Err(MastError::Conflict(
                    "Account password changed during unlock; try again".into(),
                ));
            }
        }
        let vault = self
            .store
            .get_vault_by_id(&unwrapped.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault not found".into()))?;
        if vault.kek_version != unwrapped.kek_version {
            return Err(MastError::Conflict(
                "Vault key was rotated during unlock; try again".into(),
            ));
        }
        Ok(PendingUnlock {
            keyring: Arc::clone(&self.keyring),
            vault,
            key: unwrapped.key,
            _key_guard: key_guard,
        })
    }
}

/// CPU-heavy (Argon2id): run off the async runtime.
fn unwrap_with_user_pq_key(
    vault: &Vault,
    pq_key: &UserPqKey,
    wrapped_vk: &[u8],
    account_password: &SecretString,
) -> Option<Key256> {
    let params: Argon2KdfParams = serde_json::from_str(&pq_key.kdf_params_json).ok()?;
    let secret = unseal_user_pq_secret(
        &pq_key.user_id,
        u32::try_from(pq_key.key_version).ok()?,
        &pq_key.encrypted_secret_key,
        account_password,
        &params,
    )
    .ok()?;
    unwrap_vault_key_for_user_pq(
        &vault.id,
        u32::try_from(vault.kek_version).ok()?,
        &pq_key.user_id,
        wrapped_vk,
        &secret,
    )
    .ok()
}

/// Tries every current `master_password` wrapper. CPU-heavy (Argon2id): run off the async
/// runtime, except in single-user command-line tools.
pub fn unwrap_with_master_password(
    vault: &Vault,
    wrappers: &[VaultKeyWrapper],
    password: &SecretString,
) -> Option<Key256> {
    let kek_version = u32::try_from(vault.kek_version).ok()?;
    wrappers
        .iter()
        .filter(|w| {
            w.wrapper_kind == WrapperKind::MasterPassword && w.kek_version == vault.kek_version
        })
        .find_map(|wrapper| {
            let params = serde_json::from_str(wrapper.kdf_params_json.as_deref()?).ok()?;
            unwrap_vault_key_with_password(
                password,
                &params,
                &vault.id,
                kek_version,
                &wrapper.wrapped_vk,
            )
            .ok()
        })
}
