//! Per-User hybrid post-quantum (`ML-KEM-768 + X25519`) keypairs and per-member
//! `VaultKey` wrapping for Shared / Team Vaults (ADR-0006).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use mast_core::{
    CryptoSuiteId, MastError, MastResult, PQ_SECRET_KEY_PREFIX, SecretString, UserId, VaultId,
};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{Key256, crypto_error, decode_envelope, framed, key_from_secret, open, seal};
use crate::kdf::{Argon2KdfParams, derive_kek_from_password};
use crate::recovery::PqRecoveryKeypair;

const PQ_SUITE: CryptoSuiteId = CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1;
const SECRET_SUITE: CryptoSuiteId = CryptoSuiteId::Argon2idXChaCha20Poly1305V1;
const VERSION: u16 = 1;
const PUBLIC_PREFIX: &str = "mast-pq1-pub-";
const USER_SECRET_PURPOSE: &[u8] = b"user-pq-secret";
const VAULT_WRAP_PURPOSE: &[u8] = b"user-pq-vault-key";
const X25519_LEN: usize = 32;

type KemPublicKey = <MlKem768 as KemCore>::EncapsulationKey;
type KemSecretKey = <MlKem768 as KemCore>::DecapsulationKey;

/// Per-User hybrid `ML-KEM-768 + X25519` keypair used to receive wrapped Vault Keys
/// for `ram_locked` Shared Vaults without sharing vault passwords.
#[derive(Debug)]
pub struct UserPqKeypair {
    pub public_key: String,
    pub secret_key: SecretString,
}

impl UserPqKeypair {
    pub fn generate() -> Self {
        let pair = PqRecoveryKeypair::generate();
        Self {
            public_key: pair.public_key,
            secret_key: pair.secret_key,
        }
    }
}

fn user_secret_aad(user_id: &UserId, key_version: u32) -> MastResult<Vec<u8>> {
    if user_id.as_str().is_empty() || key_version == 0 {
        return Err(MastError::Validation("invalid user PQ key context".into()));
    }
    Ok(framed(&[
        b"mast-user-pq-secret-v1",
        SECRET_SUITE.as_str().as_bytes(),
        user_id.as_str().as_bytes(),
        &key_version.to_be_bytes(),
    ]))
}

/// Seals a User's hybrid PQ secret key under their Argon2id password-derived KEK.
pub fn seal_user_pq_secret(
    user_id: &UserId,
    key_version: u32,
    secret_key: &SecretString,
    account_password: &SecretString,
    kdf_params: &Argon2KdfParams,
) -> MastResult<Vec<u8>> {
    if !secret_key.expose_secret().starts_with(PQ_SECRET_KEY_PREFIX) {
        return Err(crypto_error("invalid user PQ secret key"));
    }
    let kek = derive_kek_from_password(account_password, kdf_params)?;
    let aad = user_secret_aad(user_id, key_version)?;
    seal(
        &kek,
        USER_SECRET_PURPOSE,
        &SECRET_SUITE,
        key_version,
        &aad,
        secret_key.expose_secret().as_bytes(),
    )
}

/// Unseals a User's hybrid PQ secret key using their account password.
pub fn unseal_user_pq_secret(
    user_id: &UserId,
    key_version: u32,
    sealed_secret: &[u8],
    account_password: &SecretString,
    kdf_params: &Argon2KdfParams,
) -> MastResult<SecretString> {
    let kek = derive_kek_from_password(account_password, kdf_params)?;
    let aad = user_secret_aad(user_id, key_version)?;
    let envelope = decode_envelope(sealed_secret, &SECRET_SUITE)?;
    if envelope.kek_version != key_version {
        return Err(crypto_error("unexpected user PQ secret envelope"));
    }
    let bytes = open(&kek, USER_SECRET_PURPOSE, &aad, &envelope)?;
    let text = String::from_utf8(bytes.expose_secret().to_vec())
        .map_err(|_| crypto_error("invalid UTF-8 in user PQ secret"))?;
    if !text.starts_with(PQ_SECRET_KEY_PREFIX) {
        return Err(crypto_error("invalid user PQ secret payload"));
    }
    Ok(SecretString::new(text))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserPqVaultWrapper {
    v: u16,
    suite_id: CryptoSuiteId,
    vault_id: VaultId,
    user_id: UserId,
    kek_version: u32,
    ephemeral_x25519: [u8; X25519_LEN],
    mlkem_ciphertext: Vec<u8>,
    wrapped_key: Vec<u8>,
}

impl UserPqVaultWrapper {
    fn context(&self, recipient_x25519: &PublicKey, recipient_mlkem: &KemPublicKey) -> Vec<u8> {
        framed(&[
            b"mast-user-pq-vault-wrap-v1",
            &self.v.to_be_bytes(),
            self.suite_id.as_str().as_bytes(),
            self.vault_id.as_str().as_bytes(),
            self.user_id.as_str().as_bytes(),
            &self.kek_version.to_be_bytes(),
            &self.ephemeral_x25519,
            &self.mlkem_ciphertext,
            recipient_x25519.as_bytes(),
            recipient_mlkem.as_bytes().as_slice(),
        ])
    }
}

/// Wraps a 256-bit `VaultKey` to a specific User's hybrid `ML-KEM-768 + X25519` public key.
pub fn wrap_vault_key_for_user_pq(
    vault_id: &VaultId,
    kek_version: u32,
    user_id: &UserId,
    vault_key: &Key256,
    recipient_public_key: &str,
) -> MastResult<Vec<u8>> {
    if vault_id.as_str().is_empty() || user_id.as_str().is_empty() || kek_version == 0 {
        return Err(MastError::Validation(
            "invalid vault/user context for PQ wrapping".into(),
        ));
    }
    let public_bytes = URL_SAFE_NO_PAD
        .decode(
            recipient_public_key
                .strip_prefix(PUBLIC_PREFIX)
                .ok_or_else(|| crypto_error("invalid user PQ public key"))?,
        )
        .map_err(|_| crypto_error("invalid user PQ public key"))?;
    let (x_bytes, kem_bytes) = split_key::<KemPublicKey>(&public_bytes)?;
    let recipient_x25519 = PublicKey::from(*x_bytes);
    let recipient_mlkem = KemPublicKey::from_bytes(&kem_bytes);

    let ephemeral = StaticSecret::random();
    let x_shared = ephemeral.diffie_hellman(&recipient_x25519);
    if !x_shared.was_contributory() {
        return Err(crypto_error("non-contributory X25519 key"));
    }
    let (ciphertext, mut mlkem_shared) = recipient_mlkem
        .encapsulate(&mut OsRng)
        .map_err(|_| crypto_error("ML-KEM encapsulation failed"))?;

    let mut wrapper = UserPqVaultWrapper {
        v: VERSION,
        suite_id: PQ_SUITE,
        vault_id: vault_id.clone(),
        user_id: user_id.clone(),
        kek_version,
        ephemeral_x25519: PublicKey::from(&ephemeral).to_bytes(),
        mlkem_ciphertext: ciphertext.as_slice().to_vec(),
        wrapped_key: Vec::new(),
    };
    let context = wrapper.context(&recipient_x25519, &recipient_mlkem);
    let kek = combine_secrets(mlkem_shared.as_mut_slice(), x_shared.as_bytes(), &context)?;
    wrapper.wrapped_key = seal(
        &kek,
        VAULT_WRAP_PURPOSE,
        &PQ_SUITE,
        kek_version,
        &context,
        vault_key.as_bytes(),
    )?;
    serde_json::to_vec(&wrapper).map_err(|_| crypto_error("failed to serialize PQ vault wrapper"))
}

/// Unwraps a 256-bit `VaultKey` sealed to `user_id` using their hybrid PQ secret key.
pub fn unwrap_vault_key_for_user_pq(
    vault_id: &VaultId,
    kek_version: u32,
    user_id: &UserId,
    wrapped_vk: &[u8],
    recipient_secret_key: &SecretString,
) -> MastResult<Key256> {
    let wrapper: UserPqVaultWrapper =
        serde_json::from_slice(wrapped_vk).map_err(|_| crypto_error("invalid PQ vault wrapper"))?;
    if wrapper.v != VERSION
        || wrapper.suite_id != PQ_SUITE
        || &wrapper.vault_id != vault_id
        || &wrapper.user_id != user_id
        || wrapper.kek_version != kek_version
    {
        return Err(crypto_error("PQ vault wrapper context mismatch"));
    }
    let secret_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(
                recipient_secret_key
                    .expose_secret()
                    .strip_prefix(PQ_SECRET_KEY_PREFIX)
                    .ok_or_else(|| crypto_error("invalid user PQ secret key"))?,
            )
            .map_err(|_| crypto_error("invalid user PQ secret key"))?,
    );
    let (x_bytes, kem_bytes) = split_key::<KemSecretKey>(&secret_bytes)?;
    let x_secret = StaticSecret::from(*x_bytes);
    let recipient_x25519 = PublicKey::from(&x_secret);
    let mlkem_secret = KemSecretKey::from_bytes(&kem_bytes);
    let recipient_mlkem = mlkem_secret.encapsulation_key().clone();

    let x_shared = x_secret.diffie_hellman(&PublicKey::from(wrapper.ephemeral_x25519));
    if !x_shared.was_contributory() {
        return Err(crypto_error("non-contributory X25519 key"));
    }
    let ciphertext = Ciphertext::<MlKem768>::try_from(wrapper.mlkem_ciphertext.as_slice())
        .map_err(|_| crypto_error("invalid ML-KEM ciphertext"))?;
    let mut mlkem_shared = mlkem_secret
        .decapsulate(&ciphertext)
        .map_err(|_| crypto_error("ML-KEM decapsulation failed"))?;

    let context = wrapper.context(&recipient_x25519, &recipient_mlkem);
    let kek = combine_secrets(mlkem_shared.as_mut_slice(), x_shared.as_bytes(), &context)?;
    let envelope = decode_envelope(&wrapper.wrapped_key, &PQ_SUITE)?;
    if envelope.kek_version != kek_version {
        return Err(crypto_error("unexpected inner PQ vault wrapper envelope"));
    }
    let plaintext = open(&kek, VAULT_WRAP_PURPOSE, &context, &envelope)?;
    key_from_secret(&plaintext)
}

fn split_key<T: EncodedSizeUser>(bytes: &[u8]) -> MastResult<(&[u8; X25519_LEN], Encoded<T>)> {
    let expected = X25519_LEN + std::mem::size_of::<Encoded<T>>();
    if bytes.len() != expected {
        return Err(crypto_error("invalid PQ key length"));
    }
    let x = bytes[..X25519_LEN]
        .try_into()
        .map_err(|_| crypto_error("invalid X25519 key length"))?;
    let kem = Encoded::<T>::try_from(&bytes[X25519_LEN..])
        .map_err(|_| crypto_error("invalid ML-KEM key length"))?;
    Ok((x, kem))
}

fn combine_secrets(mlkem_shared: &mut [u8], x_shared: &[u8], context: &[u8]) -> MastResult<Key256> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(mlkem_shared.len() + x_shared.len()));
    ikm.extend_from_slice(mlkem_shared);
    ikm.extend_from_slice(x_shared);
    mlkem_shared.zeroize();
    let hkdf = Hkdf::<Sha512>::new(Some(b"mast-user-pq-wrap-v1"), &ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(context, out.as_mut())
        .map_err(|_| crypto_error("HKDF expansion failed"))?;
    Ok(Key256::from_bytes(*out))
}
