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

#[test]
fn subkeys_follow_rfc_5869_and_are_separated_by_purpose() {
    let master = Key256::from_bytes(std::array::from_fn(|n| n as u8));
    let derive = |info: &[u8]| hex::encode(derive_subkey(&master, info).as_bytes());
    // Computed with another implementation: HMAC-SHA512 with a zero salt, then one block.
    for (info, expected) in [
        (
            &b"mast.v1.oauth-as.consent-hmac"[..],
            "10282b844c89ffaf0c30793683c49a028c2049d018efeded34fc52c041d12283",
        ),
        (
            b"",
            "f5def084b086c3aea7c1ea1693f66dc54d414765f65467e0ff0bf1e7fed491c9",
        ),
    ] {
        assert_eq!(derive(info), expected);
    }
    let other = Key256::from_bytes([7; 32]);
    let keys = [
        derive(b"mast.v1.a"),
        derive(b"mast.v1.b"),
        derive(b"mast.v1.a\0"),
        hex::encode(derive_subkey(&other, b"mast.v1.a").as_bytes()),
        hex::encode(master.as_bytes()),
    ];
    for (n, key) in keys.iter().enumerate() {
        assert!(!keys[..n].contains(key), "{n}");
    }
}
