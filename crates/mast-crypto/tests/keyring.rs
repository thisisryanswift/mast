use mast_core::{
    MastError, UnmatchedHostPolicy, Vault, VaultId, VaultLockPolicy, VaultLockPolicy::*,
};
use mast_crypto::*;
use std::time::Duration;

fn vault(id: &VaultId, lock_policy: VaultLockPolicy, auto_lock_seconds: Option<i64>) -> Vault {
    Vault {
        id: id.clone(),
        owner_user_id: "owner".into(),
        slug: "vault".into(),
        display_name: "Vault".into(),
        lock_policy,
        auto_lock_seconds,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn locks_vaults_manually_on_idle_and_during_panic() {
    let ring = VaultKeyRing::default();
    let ram = VaultId::from("ram");
    let auto = VaultId::from("auto");
    let key = Key256::generate();
    ring.unlock(&vault(&ram, RamLocked, None), key.clone());
    ring.unlock(&vault(&auto, AutoUnlock, None), key.clone());
    assert_eq!(ring.get(&ram).unwrap().as_bytes(), key.as_bytes());
    assert!(ring.lock(&ram));
    assert!(!ring.lock(&ram));

    ring.unlock(&vault(&ram, RamLocked, Some(0)), key.clone());
    assert!(matches!(ring.get(&ram), Err(MastError::VaultLocked(_))));
    assert!(!ring.lock(&ram));
    ring.unlock(&vault(&ram, RamLocked, Some(0)), key.clone());
    assert_eq!(ring.sweep_expired(), vec![ram.clone()]);

    ring.unlock(&vault(&ram, RamLocked, None), key);
    assert_eq!(ring.panic_lock(), vec![ram.clone()]);
    assert!(!ring.is_unlocked(&ram));
    assert!(ring.is_unlocked(&auto));
    assert_eq!(ring.panic_lock_all(), vec![auto.clone()]);
    assert!(!ring.is_unlocked(&auto));
}

#[test]
fn key_expires_after_elapsed_idle_time() {
    let ring = VaultKeyRing::new();
    let timed = VaultId::from("timed");
    ring.unlock(&vault(&timed, RamLocked, Some(1)), Key256::generate());
    ring.get(&timed).unwrap();

    std::thread::sleep(Duration::from_secs(1));

    assert!(!ring.is_unlocked(&timed));
    assert!(matches!(ring.get(&timed), Err(MastError::VaultLocked(_))));
    assert!(ring.sweep_expired().is_empty());
}

#[test]
fn keys_are_only_handed_out_for_the_requested_version() {
    let ring = VaultKeyRing::new();
    let id = VaultId::from("v");
    ring.unlock(&vault(&id, AutoUnlock, None), Key256::generate());
    assert_eq!(ring.get_version(&id, 1).unwrap().kek_version, 1);
    assert!(matches!(
        ring.get_version(&id, 2),
        Err(MastError::Conflict(_))
    ));
}

#[test]
fn changing_the_idle_timeout_applies_to_the_cached_key() {
    let ring = VaultKeyRing::new();
    let id = VaultId::from("v");
    ring.unlock(&vault(&id, RamLocked, None), Key256::generate());
    ring.set_auto_lock(&id, Some(0));
    assert!(!ring.is_unlocked(&id));
    ring.set_auto_lock(&id, None);
    assert!(!ring.is_unlocked(&id), "a locked Vault stays locked");
}
