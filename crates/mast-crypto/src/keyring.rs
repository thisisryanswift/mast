use std::collections::HashMap;
use std::sync::{RwLock, RwLockWriteGuard};
use std::time::Instant;

use mast_core::{MastError, MastResult, VaultId, VaultLockPolicy};

use crate::Key256;

struct UnlockedVaultKey {
    key: Key256,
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

    pub fn unlock(
        &self,
        vault_id: VaultId,
        key: Key256,
        policy: VaultLockPolicy,
        auto_lock_seconds: Option<i64>,
    ) {
        self.write().insert(
            vault_id,
            UnlockedVaultKey {
                key,
                policy,
                last_accessed_ms: self.now_ms(),
                auto_lock_seconds,
            },
        );
    }

    pub fn get(&self, vault_id: &VaultId) -> MastResult<Key256> {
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
