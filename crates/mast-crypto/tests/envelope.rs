use mast_core::{Credential, CredentialId, CredentialKind, CryptoSuiteId, EncryptedEnvelope};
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

/// These bytes authenticate every stored Credential. Changing them makes all of them unreadable.
#[test]
fn a_credential_is_bound_to_its_slot_and_not_to_its_row() {
    let credential = Credential {
        id: CredentialId::from("row-1"),
        vault_id: "vault-a".into(),
        service_id: "service-a".into(),
        credential_kind: CredentialKind::StaticSecret,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 7,
        wrapped_dek: vec![],
        ciphertext: vec![],
        expires_at: None,
        created_at: 1,
        updated_at: 1,
    };
    let bound = |credential: &Credential| {
        EnvelopeAad::for_credential(credential)
            .unwrap()
            .canonical_bytes()
    };
    let expected = EnvelopeAad {
        schema_v: 1,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        vault_id: "vault-a",
        record_id: "service-a",
        key_version: 7,
        field: "static_secret",
    };
    assert_eq!(bound(&credential), expected.canonical_bytes());
    // Written out by hand: each field after its length as a big-endian u64.
    let literal: &[u8] = b"\
        \0\0\0\0\0\0\0\x02\x00\x01\
        \0\0\0\0\0\0\0\x14xchacha20poly1305-v1\
        \0\0\0\0\0\0\0\x07vault-a\
        \0\0\0\0\0\0\0\x09service-a\
        \0\0\0\0\0\0\0\x04\x00\x00\x00\x07\
        \0\0\0\0\0\0\0\x0dstatic_secret";
    assert_eq!(bound(&credential), literal);

    let mut replaced = credential.clone();
    replaced.id = CredentialId::from("row-2");
    replaced.updated_at = 2;
    assert_eq!(bound(&replaced), bound(&credential));
    let mut moved = credential.clone();
    moved.service_id = "service-b".into();
    assert_ne!(bound(&moved), bound(&credential));

    let mut invalid = credential;
    invalid.key_version = -1;
    assert!(EnvelopeAad::for_credential(&invalid).is_err());
}
