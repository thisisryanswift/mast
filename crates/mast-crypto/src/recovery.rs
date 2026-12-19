//! MAST-specific Recovery Kits built from ML-KEM-768 and ephemeral X25519.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use mast_core::{CryptoSuiteId, MastResult, SecretString, VaultId};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{Key256, crypto_error, decode_envelope, framed, key_from_secret, open, seal};

const SUITE: CryptoSuiteId = CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1;
const VERSION: u16 = 1;
const PUBLIC_PREFIX: &str = "mast-pq1-pub-";
const SECRET_PREFIX: &str = "mast-pq1-sec-";
const BEGIN: &str = "-----BEGIN MAST PQ RECOVERY KIT-----";
const END: &str = "-----END MAST PQ RECOVERY KIT-----";
const PURPOSE: &[u8] = b"recovery-vault-key";
const X25519_LEN: usize = 32;
const MLKEM_SECRET_LEN: usize = 2400;

type KemPublicKey = <MlKem768 as KemCore>::EncapsulationKey;
type KemSecretKey = <MlKem768 as KemCore>::DecapsulationKey;

#[derive(Debug)]
pub struct PqRecoveryKeypair {
    pub public_key: String,
    pub secret_key: SecretString,
}

impl PqRecoveryKeypair {
    pub fn generate() -> Self {
        let (decapsulation, encapsulation) = MlKem768::generate(&mut OsRng);
        let x_secret = StaticSecret::random_from_rng(OsRng);
        let x_public = PublicKey::from(&x_secret);

        let mut public_bytes = x_public.as_bytes().to_vec();
        public_bytes.extend_from_slice(encapsulation.as_bytes().as_slice());
        let public_key = format!("{PUBLIC_PREFIX}{}", URL_SAFE_NO_PAD.encode(public_bytes));

        let mut secret_bytes = Zeroizing::new(Vec::with_capacity(X25519_LEN + MLKEM_SECRET_LEN));
        secret_bytes.extend_from_slice(x_secret.as_bytes());
        let mut encoded_secret = decapsulation.as_bytes();
        secret_bytes.extend_from_slice(encoded_secret.as_slice());
        encoded_secret.as_mut_slice().zeroize();
        let encoded_len = base64::encoded_len(secret_bytes.len(), false).expect("fixed key length");
        let mut secret_key = String::with_capacity(SECRET_PREFIX.len() + encoded_len);
        secret_key.push_str(SECRET_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&*secret_bytes, &mut secret_key);

        Self {
            public_key,
            secret_key: SecretString::new(secret_key),
        }
    }
}

#[derive(Debug)]
pub struct RecoveredVaultKey {
    pub vault_id: VaultId,
    pub kek_version: u32,
    pub vault_key: Key256,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBundle {
    v: u16,
    suite_id: CryptoSuiteId,
    vault_id: VaultId,
    kek_version: u32,
    ephemeral_x25519: [u8; X25519_LEN],
    mlkem_ciphertext: Vec<u8>,
    wrapped_key: Vec<u8>,
}

impl RecoveryBundle {
    fn context(&self, recipient_x25519: &PublicKey, recipient_mlkem: &KemPublicKey) -> Vec<u8> {
        framed(&[
            b"mast-pq-recovery-v1",
            &self.v.to_be_bytes(),
            self.suite_id.as_str().as_bytes(),
            self.vault_id.as_str().as_bytes(),
            &self.kek_version.to_be_bytes(),
            &self.ephemeral_x25519,
            &self.mlkem_ciphertext,
            recipient_x25519.as_bytes(),
            recipient_mlkem.as_bytes().as_slice(),
        ])
    }
}

pub fn seal_recovery_kit(
    vault_id: &VaultId,
    kek_version: u32,
    vault_key: &Key256,
    recipient_pub: &str,
) -> MastResult<String> {
    validate_vault_id(vault_id)?;
    let public_bytes = URL_SAFE_NO_PAD
        .decode(
            recipient_pub
                .strip_prefix(PUBLIC_PREFIX)
                .ok_or_else(invalid_key)?,
        )
        .map_err(|_| invalid_key())?;
    let (x_bytes, kem_bytes) = split_key::<KemPublicKey>(&public_bytes)?;
    let recipient_x25519 = PublicKey::from(*x_bytes);
    let recipient_mlkem = KemPublicKey::from_bytes(kem_bytes);

    let ephemeral = StaticSecret::random_from_rng(OsRng);
    let x_shared = ephemeral.diffie_hellman(&recipient_x25519);
    if !x_shared.was_contributory() {
        return Err(invalid_key());
    }
    let (ciphertext, mut mlkem_shared) = recipient_mlkem
        .encapsulate(&mut OsRng)
        .map_err(|_| crypto_error("ML-KEM encapsulation failed"))?;
    let mut bundle = RecoveryBundle {
        v: VERSION,
        suite_id: SUITE,
        vault_id: vault_id.clone(),
        kek_version,
        ephemeral_x25519: PublicKey::from(&ephemeral).to_bytes(),
        mlkem_ciphertext: ciphertext.as_slice().to_vec(),
        wrapped_key: Vec::new(),
    };
    let context = bundle.context(&recipient_x25519, &recipient_mlkem);
    let kek = combine_secrets(mlkem_shared.as_mut_slice(), x_shared.as_bytes(), &context)?;
    bundle.wrapped_key = seal(
        &kek,
        PURPOSE,
        &SUITE,
        kek_version,
        &context,
        vault_key.as_bytes(),
    )?;
    let json = serde_json::to_vec(&bundle).map_err(|_| invalid_kit())?;
    Ok(format!(
        "{BEGIN}\n{}\n{END}\n",
        URL_SAFE_NO_PAD.encode(json)
    ))
}

pub fn unseal_recovery_kit(
    armored_kit: &str,
    secret_key: &SecretString,
) -> MastResult<RecoveredVaultKey> {
    let mut lines = armored_kit.lines();
    if lines.next() != Some(BEGIN) {
        return Err(invalid_kit());
    }
    let armored_body = lines.next().ok_or_else(invalid_kit)?;
    if lines.next() != Some(END) || lines.next().is_some() {
        return Err(invalid_kit());
    }
    let json = URL_SAFE_NO_PAD
        .decode(armored_body)
        .map_err(|_| invalid_kit())?;
    let bundle: RecoveryBundle = serde_json::from_slice(&json).map_err(|_| invalid_kit())?;
    if bundle.v != VERSION || bundle.suite_id != SUITE {
        return Err(invalid_kit());
    }
    validate_vault_id(&bundle.vault_id)?;
    let wrapped = decode_envelope(&bundle.wrapped_key, &SUITE)?;
    if wrapped.kek_version != bundle.kek_version {
        return Err(invalid_kit());
    }

    let mut key_bytes = Zeroizing::new([0; X25519_LEN + MLKEM_SECRET_LEN]);
    let encoded = secret_key
        .expose_secret()
        .strip_prefix(SECRET_PREFIX)
        .ok_or_else(invalid_key)?;
    let decoded_len = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut *key_bytes)
        .map_err(|_| invalid_key())?;
    let (x_bytes, kem_bytes) = split_key::<KemSecretKey>(&key_bytes[..decoded_len])?;
    let x_secret = StaticSecret::from(*x_bytes);
    let decapsulation = KemSecretKey::from_bytes(kem_bytes);
    let ciphertext: &Ciphertext<MlKem768> = bundle
        .mlkem_ciphertext
        .as_slice()
        .try_into()
        .map_err(|_| invalid_kit())?;
    let x_shared = x_secret.diffie_hellman(&PublicKey::from(bundle.ephemeral_x25519));
    if !x_shared.was_contributory() {
        return Err(invalid_kit());
    }
    let mut mlkem_shared = decapsulation
        .decapsulate(ciphertext)
        .map_err(|_| crypto_error("ML-KEM decapsulation failed"))?;
    let context = bundle.context(
        &PublicKey::from(&x_secret),
        decapsulation.encapsulation_key(),
    );
    let kek = combine_secrets(mlkem_shared.as_mut_slice(), x_shared.as_bytes(), &context)?;
    let vault_key = key_from_secret(&open(&kek, PURPOSE, &context, &wrapped)?)?;
    Ok(RecoveredVaultKey {
        vault_id: bundle.vault_id,
        kek_version: bundle.kek_version,
        vault_key,
    })
}

fn split_key<K: EncodedSizeUser>(bytes: &[u8]) -> MastResult<(&[u8; X25519_LEN], &Encoded<K>)> {
    let (x, kem) = bytes.split_at_checked(X25519_LEN).ok_or_else(invalid_key)?;
    Ok((
        x.try_into().map_err(|_| invalid_key())?,
        kem.try_into().map_err(|_| invalid_key())?,
    ))
}

fn combine_secrets(
    mlkem: &mut [u8],
    x25519: &[u8; X25519_LEN],
    context: &[u8],
) -> MastResult<Key256> {
    let mut input = Zeroizing::new([0; 64]);
    input[..32].copy_from_slice(mlkem);
    mlkem.zeroize();
    input[32..].copy_from_slice(x25519);
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(Some(b"MAST Recovery Kit v1"), &*input)
        .expand(context, &mut *key)
        .map_err(|_| crypto_error("recovery key derivation failed"))?;
    Ok(Key256::from_bytes(*key))
}

fn validate_vault_id(vault_id: &VaultId) -> MastResult<()> {
    if vault_id.as_str().is_empty() {
        return Err(invalid_kit());
    }
    Ok(())
}

fn invalid_key() -> mast_core::MastError {
    crypto_error("invalid recovery key")
}

fn invalid_kit() -> mast_core::MastError {
    crypto_error("invalid Recovery Kit")
}
