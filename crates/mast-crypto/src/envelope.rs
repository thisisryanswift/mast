use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use mast_core::{Credential, CryptoSuiteId, EncryptedEnvelope, MastError, MastResult, SecretBytes};
use rand::{RngCore, rngs::OsRng};
use zeroize::{Zeroize, ZeroizeOnDrop};

const ENVELOPE_VERSION: u16 = 1;
const NONCE_LEN: usize = 24;
const SUITE: CryptoSuiteId = CryptoSuiteId::XChaCha20Poly1305V1;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key256([u8; 32]);

impl Key256 {
    pub fn generate() -> Self {
        let mut key = Self([0; 32]);
        OsRng.fill_bytes(&mut key.0);
        key
    }

    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let key = Self(bytes);
        bytes.zeroize();
        key
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Key256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key256([REDACTED])")
    }
}

#[derive(Clone, Debug)]
pub struct EnvelopeAad<'a> {
    pub schema_v: u16,
    pub suite_id: CryptoSuiteId,
    pub vault_id: &'a str,
    pub record_id: &'a str,
    pub key_version: u32,
    pub field: &'a str,
}

impl<'a> EnvelopeAad<'a> {
    /// Binds `credential` to its slot: its Vault, Service and kind, which the Store upserts as
    /// one row, and the version of the Vault Key. Everything that seals or opens a Credential
    /// must use this, or the others cannot read it.
    pub fn for_credential(credential: &'a Credential) -> MastResult<Self> {
        Ok(Self {
            schema_v: 1,
            suite_id: credential.suite_id.clone(),
            vault_id: credential.vault_id.as_str(),
            record_id: credential.service_id.as_str(),
            key_version: u32::try_from(credential.key_version)
                .map_err(|_| MastError::Crypto("Invalid Vault Key version".into()))?,
            field: credential.credential_kind.as_str(),
        })
    }

    /// Length-prefixed fields in schema order, with big-endian integers and UTF-8 strings.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        framed(&[
            &self.schema_v.to_be_bytes(),
            self.suite_id.as_str().as_bytes(),
            self.vault_id.as_bytes(),
            self.record_id.as_bytes(),
            &self.key_version.to_be_bytes(),
            self.field.as_bytes(),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct SealedRecord {
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn encrypt_record(
    vault_key: &Key256,
    aad: &EnvelopeAad<'_>,
    plaintext: &[u8],
) -> MastResult<SealedRecord> {
    require_record_suite(aad)?;
    let context = aad.canonical_bytes();
    let dek = Key256::generate();
    Ok(SealedRecord {
        wrapped_dek: seal(
            vault_key,
            b"record-dek",
            &SUITE,
            aad.key_version,
            &context,
            dek.as_bytes(),
        )?,
        ciphertext: seal(
            &dek,
            b"record-data",
            &SUITE,
            aad.key_version,
            &context,
            plaintext,
        )?,
    })
}

pub fn decrypt_record(
    vault_key: &Key256,
    aad: &EnvelopeAad<'_>,
    sealed: &SealedRecord,
) -> MastResult<SecretBytes> {
    require_record_suite(aad)?;
    let context = aad.canonical_bytes();
    let wrapped = decode_envelope(&sealed.wrapped_dek, &SUITE)?;
    let ciphertext = decode_envelope(&sealed.ciphertext, &SUITE)?;
    if wrapped.kek_version != aad.key_version || ciphertext.kek_version != aad.key_version {
        return Err(crypto_error("record key version mismatch"));
    }

    let dek = key_from_secret(&open(vault_key, b"record-dek", &context, &wrapped)?)?;
    open(&dek, b"record-data", &context, &ciphertext)
}

pub fn encrypt_blob(
    key: &Key256,
    aad: &[u8],
    kek_version: u32,
    plaintext: &[u8],
) -> MastResult<Vec<u8>> {
    seal(key, b"blob", &SUITE, kek_version, aad, plaintext)
}

pub fn decrypt_blob(key: &Key256, aad: &[u8], blob: &[u8]) -> MastResult<SecretBytes> {
    open(key, b"blob", aad, &decode_envelope(blob, &SUITE)?)
}

fn require_record_suite(aad: &EnvelopeAad<'_>) -> MastResult<()> {
    if aad.suite_id != SUITE {
        return Err(crypto_error("unsupported record suite"));
    }
    Ok(())
}

pub(crate) fn framed(fields: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

fn authenticated_context(
    purpose: &[u8],
    suite: &CryptoSuiteId,
    kek_version: u32,
    aad: &[u8],
) -> Vec<u8> {
    framed(&[
        b"mast-envelope-v1",
        purpose,
        &ENVELOPE_VERSION.to_be_bytes(),
        suite.as_str().as_bytes(),
        &kek_version.to_be_bytes(),
        aad,
    ])
}

pub(crate) fn seal(
    key: &Key256,
    purpose: &[u8],
    suite: &CryptoSuiteId,
    kek_version: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> MastResult<Vec<u8>> {
    let context = authenticated_context(purpose, suite, kek_version, aad);
    let mut nonce = [0; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.as_bytes().into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &context,
            },
        )
        .map_err(|_| crypto_error("envelope encryption failed"))?;
    serde_json::to_vec(&EncryptedEnvelope {
        v: ENVELOPE_VERSION,
        suite_id: suite.clone(),
        kek_version,
        nonce: nonce.to_vec(),
        ciphertext,
    })
    .map_err(|_| crypto_error("envelope serialization failed"))
}

pub(crate) fn decode_envelope(
    bytes: &[u8],
    suite: &CryptoSuiteId,
) -> MastResult<EncryptedEnvelope> {
    let envelope: EncryptedEnvelope =
        serde_json::from_slice(bytes).map_err(|_| crypto_error("invalid encrypted envelope"))?;
    if envelope.v != ENVELOPE_VERSION || &envelope.suite_id != suite {
        return Err(crypto_error("unsupported encrypted envelope"));
    }
    Ok(envelope)
}

pub(crate) fn open(
    key: &Key256,
    purpose: &[u8],
    aad: &[u8],
    envelope: &EncryptedEnvelope,
) -> MastResult<SecretBytes> {
    let nonce: &[u8; NONCE_LEN] = envelope
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| crypto_error("invalid envelope nonce"))?;
    let context = authenticated_context(purpose, &envelope.suite_id, envelope.kek_version, aad);
    XChaCha20Poly1305::new(key.as_bytes().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &context,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| crypto_error("envelope authentication failed"))
}

pub(crate) fn key_from_secret(secret: &SecretBytes) -> MastResult<Key256> {
    secret
        .expose_secret()
        .try_into()
        .map(Key256::from_bytes)
        .map_err(|_| crypto_error("invalid key length"))
}

pub(crate) fn crypto_error(message: &str) -> MastError {
    MastError::Crypto(message.into())
}
