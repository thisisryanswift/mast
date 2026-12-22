use mast_core::{SecretString, UserId, VaultId};
use mast_crypto::{
    Argon2KdfParams, Key256, UserPqKeypair, seal_user_pq_secret, unseal_user_pq_secret,
    unwrap_vault_key_for_user_pq, wrap_vault_key_for_user_pq,
};

#[test]
fn user_pq_keypair_seals_secret_and_wraps_shared_vault_key() {
    let user_a = UserId::new();
    let user_b = UserId::new();
    let vault_id = VaultId::new();
    let password = SecretString::new("user-account-password-123");
    let wrong_password = SecretString::new("wrong-account-password-999");
    let params = Argon2KdfParams {
        salt: [7; 16],
        m: 1024,
        t: 1,
        p: 1,
    };

    let pair = UserPqKeypair::generate();
    let sealed = seal_user_pq_secret(&user_a, 1, &pair.secret_key, &password, &params).unwrap();

    // Unseal with right password & context succeeds
    let recovered_secret = unseal_user_pq_secret(&user_a, 1, &sealed, &password, &params).unwrap();
    assert_eq!(
        recovered_secret.expose_secret(),
        pair.secret_key.expose_secret()
    );

    // Wrong password or wrong user_id fails closed
    assert!(unseal_user_pq_secret(&user_a, 1, &sealed, &wrong_password, &params).is_err());
    assert!(unseal_user_pq_secret(&user_b, 1, &sealed, &password, &params).is_err());
    assert!(unseal_user_pq_secret(&user_a, 2, &sealed, &password, &params).is_err());

    // Wrap a 256-bit Vault Key to user_a's PQ public key
    let vk = Key256::generate();
    let wrapped = wrap_vault_key_for_user_pq(&vault_id, 1, &user_a, &vk, &pair.public_key).unwrap();

    let unwrapped =
        unwrap_vault_key_for_user_pq(&vault_id, 1, &user_a, &wrapped, &recovered_secret).unwrap();
    assert_eq!(unwrapped.as_bytes(), vk.as_bytes());

    // Wrong user_id, vault_id, kek_version, or keypair all fail closed
    assert!(
        unwrap_vault_key_for_user_pq(&vault_id, 1, &user_b, &wrapped, &recovered_secret).is_err()
    );
    assert!(
        unwrap_vault_key_for_user_pq(&VaultId::new(), 1, &user_a, &wrapped, &recovered_secret)
            .is_err()
    );
    assert!(
        unwrap_vault_key_for_user_pq(&vault_id, 2, &user_a, &wrapped, &recovered_secret).is_err()
    );
    let other_pair = UserPqKeypair::generate();
    assert!(
        unwrap_vault_key_for_user_pq(&vault_id, 1, &user_a, &wrapped, &other_pair.secret_key)
            .is_err()
    );
}
