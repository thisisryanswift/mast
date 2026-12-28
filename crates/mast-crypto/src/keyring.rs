use std::collections::HashMap;
use std::sync::{RwLock, RwLockWriteGuard};
use std::time::Instant;

use mast_core::{MastError, MastResult, Vault, VaultId, VaultLockPolicy};

use crate::Key256;

/// A Vault Key together with the `kek_version` it belongs to. Seal with this pair rather
/// than a version read from the Vault row, which a rotation may already have advanced.
#[derive(Clone, Debug)]
pub struct VersionedVaultKey {
    key: Key256,
    pub kek_version: i64,
}

impl std::ops::Deref for VersionedVaultKey {
    type Target = Key256;

    fn deref(&self) -> &Key256 {
        &self.key
    }
}

struct UnlockedVaultKey {
    key: VersionedVaultKey,
    policy: VaultLockPolicy,
    last_accessed_ms: u128,
    auto_lock_seconds: Option<i64>,
}

impl UnlockedVaultKey {
    fn expired(&self, now_ms: u128) -> bool {
        self.auto_lock_seconds.is_some_and(|seconds| {
            now_ms - self.last_accessed_ms >= (seconds.max(0) as u128) * 1000
        })
    }
}

/// Holds unlocked Vault Keys in memory. Keys handed to callers are scoped
/// copies that zeroize when dropped, independently of the cached key.
pub struct VaultKeyRing {
    keys: RwLock<HashMap<VaultId, UnlockedVaultKey>>,
    started_at: Instant,
}

impl Default for VaultKeyRing {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultKeyRing {
    pub fn new() -> Self {
        Self {
            keys: RwLock::default(),
            started_at: Instant::now(),
        }
    }

    /// Caches `key` as the Vault Key for `vault.kek_version`. A newer cached version is
    /// kept, so a slow unlock cannot replace the result of a rotation.
    pub fn unlock(&self, vault: &Vault, key: Key256) {
        let mut keys = self.write();
        let now = self.now_ms();
        if keys.get(&vault.id).is_some_and(|cached| {
            cached.key.kek_version > vault.kek_version && !cached.expired(now)
        }) {
            return;
        }
        keys.insert(
            vault.id.clone(),
            UnlockedVaultKey {
                key: VersionedVaultKey {
                    key,
                    kek_version: vault.kek_version,
                },
                policy: vault.lock_policy,
                last_accessed_ms: now,
                auto_lock_seconds: vault.auto_lock_seconds,
            },
        );
    }

    /// Changes the idle timeout of an unlocked Vault and restarts its timer.
    pub fn set_auto_lock(&self, vault_id: &VaultId, auto_lock_seconds: Option<i64>) {
        let mut keys = self.write();
        let now = self.now_ms();
        if let Some(entry) = keys.get_mut(vault_id)
            && !entry.expired(now)
        {
            entry.auto_lock_seconds = auto_lock_seconds;
            entry.last_accessed_ms = now;
        }
    }

    /// The Vault Key for exactly `kek_version`; `Conflict` while a rotation has only
    /// reached one of the database and this keyring.
    pub fn get_version(
        &self,
        vault_id: &VaultId,
        kek_version: i64,
    ) -> MastResult<VersionedVaultKey> {
        let key = self.get(vault_id)?;
        if key.kek_version != kek_version {
            return Err(MastError::Conflict(
                "vault key was rotated concurrently; retry".into(),
            ));
        }
        Ok(key)
    }

    pub fn get(&self, vault_id: &VaultId) -> MastResult<VersionedVaultKey> {
        let mut keys = self.write();
        let now = self.now_ms();
        if let Some(entry) = keys.get_mut(vault_id)
            && !entry.expired(now)
        {
            entry.last_accessed_ms = now;
            return Ok(entry.key.clone());
        }
        keys.remove(vault_id);
        Err(MastError::VaultLocked(vault_id.to_string()))
    }

    /// Reads the unlocked Vault Key without extending its idle auto-lock timer
    /// (for non-secret management metadata reads such as `ServiceDto`).
    pub fn peek(&self, vault_id: &VaultId) -> MastResult<VersionedVaultKey> {
        let mut keys = self.write();
        let now = self.now_ms();
        if let Some(entry) = keys.get(vault_id)
            && !entry.expired(now)
        {
            return Ok(entry.key.clone());
        }
        keys.remove(vault_id);
        Err(MastError::VaultLocked(vault_id.to_string()))
    }

    /// Version-checked [`Self::peek`] that does not reset the Vault idle timer.
    pub fn peek_version(
        &self,
        vault_id: &VaultId,
        kek_version: i64,
    ) -> MastResult<VersionedVaultKey> {
        let key = self.peek(vault_id)?;
        if key.kek_version != kek_version {
            return Err(MastError::Conflict(
                "vault key was rotated concurrently; retry".into(),
            ));
        }
        Ok(key)
    }

    pub fn is_unlocked(&self, vault_id: &VaultId) -> bool {
        let mut keys = self.write();
        match keys.get(vault_id) {
            Some(entry) if !entry.expired(self.now_ms()) => true,
            _ => {
                keys.remove(vault_id);
                false
            }
        }
    }

    pub fn lock(&self, vault_id: &VaultId) -> bool {
        self.write().remove(vault_id).is_some()
    }

    pub fn panic_lock(&self) -> Vec<VaultId> {
        self.evict(|entry| entry.policy == VaultLockPolicy::RamLocked)
    }

    pub fn panic_lock_all(&self) -> Vec<VaultId> {
        self.evict(|_| true)
    }

    pub fn sweep_expired(&self) -> Vec<VaultId> {
        let mut keys = self.write();
        let now = self.now_ms();
        Self::remove_matching(&mut keys, |entry| entry.expired(now))
    }

    fn evict(&self, matches: impl FnMut(&UnlockedVaultKey) -> bool) -> Vec<VaultId> {
        Self::remove_matching(&mut self.write(), matches)
    }

    fn remove_matching(
        keys: &mut HashMap<VaultId, UnlockedVaultKey>,
        mut matches: impl FnMut(&UnlockedVaultKey) -> bool,
    ) -> Vec<VaultId> {
        let mut removed = Vec::new();
        keys.retain(|id, entry| {
            if matches(entry) {
                removed.push(id.clone());
                false
            } else {
                true
            }
        });
        removed.sort_unstable();
        removed
    }

    fn now_ms(&self) -> u128 {
        self.started_at.elapsed().as_millis()
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<VaultId, UnlockedVaultKey>> {
        self.keys.write().unwrap_or_else(|poisoned| {
            let mut keys = poisoned.into_inner();
            keys.clear();
            self.keys.clear_poison();
            keys
        })
    }
}
