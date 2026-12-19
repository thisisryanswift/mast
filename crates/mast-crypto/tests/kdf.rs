use mast_core::{CryptoSuiteId, EncryptedEnvelope, SecretString, VaultId};
use mast_crypto::*;

#[test]
fn passwords_and_vault_wrappers_fail_closed() {
    let password = SecretString::new("test passphrase");
    let wrong = SecretString::new("different passphrase");
    let phc = hash_password(&password).unwrap();
    assert!(phc.starts_with("$argon2id$v=19$"));
    assert!(verify_password(&password, &phc).unwrap());
    assert!(!verify_password(&wrong, &phc).unwrap());
    assert!(verify_password(&password, "broken").is_err());
    assert!(verify_password(&password, &phc.replace("argon2id", "argon2i")).is_err());

    let vault = VaultId::from("vault-a");
    let key = Key256::generate();
    let params = Argon2KdfParams::generate();
    let wrapped = wrap_vault_key_with_password(&password, &params, &vault, 2, &key).unwrap();
    let envelope: EncryptedEnvelope = serde_json::from_slice(&wrapped).unwrap();
    assert_eq!(
        envelope.suite_id,
        CryptoSuiteId::Argon2idXChaCha20Poly1305V1
    );
    assert_eq!(
        unwrap_vault_key_with_password(&password, &params, &vault, 2, &wrapped)
            .unwrap()
            .as_bytes(),
        key.as_bytes()
    );
    assert!(unwrap_vault_key_with_password(&wrong, &params, &vault, 2, &wrapped).is_err());
    assert!(unwrap_vault_key_with_password(&password, &params, &vault, 3, &wrapped).is_err());

    let host = Key256::generate();
    let wrapped = wrap_vault_key_with_host_key(&host, &vault, 2, &key).unwrap();
    assert_eq!(
        unwrap_vault_key_with_host_key(&host, &vault, 2, &wrapped)
            .unwrap()
            .as_bytes(),
        key.as_bytes()
    );
    assert!(unwrap_vault_key_with_host_key(&host, &VaultId::from("vault-b"), 2, &wrapped).is_err());
}

#[test]
fn host_key_is_persistent_and_rejects_wrong_length() {
    let directory = std::env::temp_dir().join(format!("mast-key-test-{}", VaultId::new()));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("host-key");
    let key = load_or_create_host_key(&path).unwrap();
    assert_eq!(
        load_or_create_host_key(&path).unwrap().as_bytes(),
        key.as_bytes()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::write(&path, [0; 33]).unwrap();
    assert!(load_or_create_host_key(&path).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}
