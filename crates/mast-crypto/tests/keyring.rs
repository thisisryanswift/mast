use mast_core::{MastError, VaultId, VaultLockPolicy::*};
use mast_crypto::*;
use std::time::Duration;

#[test]
fn locks_vaults_manually_on_idle_and_during_panic() {
    let ring = VaultKeyRing::default();
    let ram = VaultId::from("ram");
    let auto = VaultId::from("auto");
    let key = Key256::generate();
    ring.unlock(ram.clone(), key.clone(), RamLocked, None);
    ring.unlock(auto.clone(), key.clone(), AutoUnlock, None);
    assert_eq!(ring.get(&ram).unwrap().as_bytes(), key.as_bytes());
    assert!(ring.lock(&ram));
    assert!(!ring.lock(&ram));

    ring.unlock(ram.clone(), key.clone(), RamLocked, Some(0));
    assert!(matches!(ring.get(&ram), Err(MastError::VaultLocked(_))));
    assert!(!ring.lock(&ram));
    ring.unlock(ram.clone(), key.clone(), RamLocked, Some(0));
    assert_eq!(ring.sweep_expired(), vec![ram.clone()]);

    ring.unlock(ram.clone(), key, RamLocked, None);
    assert_eq!(ring.panic_lock(), vec![ram.clone()]);
    assert!(!ring.is_unlocked(&ram));
    assert!(ring.is_unlocked(&auto));
    assert_eq!(ring.panic_lock_all(), vec![auto.clone()]);
    assert!(!ring.is_unlocked(&auto));
}

#[test]
fn key_expires_after_elapsed_idle_time() {
    let ring = VaultKeyRing::new();
    let vault = VaultId::from("timed");
    ring.unlock(vault.clone(), Key256::generate(), RamLocked, Some(1));
    ring.get(&vault).unwrap();

    std::thread::sleep(Duration::from_secs(1));

    assert!(!ring.is_unlocked(&vault));
    assert!(matches!(ring.get(&vault), Err(MastError::VaultLocked(_))));
    assert!(ring.sweep_expired().is_empty());
}
