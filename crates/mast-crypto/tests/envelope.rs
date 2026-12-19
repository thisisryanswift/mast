use mast_core::{CryptoSuiteId, EncryptedEnvelope};
use mast_crypto::*;

#[test]
fn record_binds_context_and_rejects_wrong_key_and_invalid_envelopes() {
    let key = Key256::generate();
    let aad = EnvelopeAad {
        schema_v: 1,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        vault_id: "vault-a",
        record_id: "credential-a",
        key_version: 7,
        field: "refresh_token",
    };
    let mut sealed = encrypt_record(&key, &aad, b"test credential").unwrap();
    assert_eq!(
        decrypt_record(&key, &aad, &sealed).unwrap().expose_secret(),
        b"test credential"
    );
    let other_vault = EnvelopeAad {
        vault_id: "vault-b",
        ..aad.clone()
    };
    assert!(decrypt_record(&key, &other_vault, &sealed).is_err());
    assert!(decrypt_record(&Key256::generate(), &aad, &sealed).is_err());

    let mut envelope: EncryptedEnvelope = serde_json::from_slice(&sealed.ciphertext).unwrap();
    assert_eq!(envelope.suite_id, CryptoSuiteId::XChaCha20Poly1305V1);
    assert_eq!(envelope.kek_version, 7);
    let mut unknown = serde_json::to_value(&envelope).unwrap();
    unknown["suite_id"] = "unrecognized-v1".into();
    sealed.ciphertext = serde_json::to_vec(&unknown).unwrap();
    assert!(decrypt_record(&key, &aad, &sealed).is_err());

    envelope.ciphertext[0] ^= 1;
    sealed.ciphertext = serde_json::to_vec(&envelope).unwrap();
    assert!(decrypt_record(&key, &aad, &sealed).is_err());
}

#[test]
fn blob_authenticates_metadata_and_aad() {
    let key = Key256::generate();
    let blob = encrypt_blob(&key, b"flow-a", 4, b"verifier").unwrap();
    assert_eq!(
        decrypt_blob(&key, b"flow-a", &blob)
            .unwrap()
            .expose_secret(),
        b"verifier"
    );
    assert!(decrypt_blob(&key, b"flow-b", &blob).is_err());
    let mut envelope: EncryptedEnvelope = serde_json::from_slice(&blob).unwrap();
    envelope.kek_version += 1;
    assert!(decrypt_blob(&key, b"flow-a", &serde_json::to_vec(&envelope).unwrap()).is_err());
}
