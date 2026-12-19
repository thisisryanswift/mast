use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use mast_core::VaultId;
use mast_crypto::*;
use serde_json::Value;

#[test]
fn recovery_binds_kit_to_recipient_vault_and_ciphertext() {
    let recipient = PqRecoveryKeypair::generate();
    let wrong = PqRecoveryKeypair::generate();
    let vault = VaultId::from("vault-original");
    let key = Key256::generate();
    let kit = seal_recovery_kit(&vault, 3, &key, &recipient.public_key).unwrap();
    let recovered = unseal_recovery_kit(&kit, &recipient.secret_key).unwrap();
    assert_eq!(recovered.vault_id, vault);
    assert_eq!(recovered.kek_version, 3);
    assert_eq!(recovered.vault_key.as_bytes(), key.as_bytes());
    assert!(unseal_recovery_kit(&kit, &wrong.secret_key).is_err());

    let lines: Vec<_> = kit.lines().collect();
    let content = URL_SAFE_NO_PAD.decode(lines[1]).unwrap();
    for (field, value) in [
        ("vault_id", Value::from("vault-replaced")),
        ("kek_version", Value::from(4)),
        ("suite_id", Value::from("xchacha20poly1305-v1")),
    ] {
        let mut bundle: Value = serde_json::from_slice(&content).unwrap();
        bundle[field] = value;
        let altered = format!(
            "{}\n{}\n{}\n",
            lines[0],
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bundle).unwrap()),
            lines[2]
        );
        assert!(
            unseal_recovery_kit(&altered, &recipient.secret_key).is_err(),
            "{field}"
        );
    }
    let mut bundle: Value = serde_json::from_slice(&content).unwrap();
    let bytes = bundle["mlkem_ciphertext"].as_array_mut().unwrap();
    let i = bytes.len() / 2;
    bytes[i] = Value::from(bytes[i].as_u64().unwrap() ^ 1);
    let altered = format!(
        "{}\n{}\n{}\n",
        lines[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bundle).unwrap()),
        lines[2]
    );
    assert!(unseal_recovery_kit(&altered, &recipient.secret_key).is_err());
}
