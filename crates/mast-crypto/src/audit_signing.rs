//! Versioned hybrid Ed25519 + ML-DSA-65 signing for live and archived Audit Log checkpoints.
//!
//! Verification uses a strict fail-closed AND-combiner: both the classical Ed25519 signature
//! (`verify_strict`) and the post-quantum FIPS 204 ML-DSA-65 signature must verify over the
//! canonical `mast.audit-checkpoint.v1` payload.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use mast_core::{
    AUDIT_HASH_LEN, AUDIT_SIGNING_SECRET_KEY_PREFIX, AuditCheckpointKind, AuditCheckpointSignature,
    AuditSignatureSuiteId, MastError, MastResult, VaultId,
};
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, MlDsa65, Seed as MlDsaSeed,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::audit::AuditArchiveSummary;
use crate::envelope::{crypto_error, framed};

pub const AUDIT_VERIFYING_KEY_PREFIX: &str = "mast-vk1-";

const SUITE_V1: AuditSignatureSuiteId = AuditSignatureSuiteId::Ed25519MlDsa65V1;
const FORMAT_VERSION: u16 = 1;
const CHECKPOINT_SIGNING_DOMAIN: &[u8] = b"mast.audit-checkpoint.v1";
const VERIFYING_KEY_FINGERPRINT_DOMAIN: &[u8] = b"mast.audit-verifying-key.v1";
const SIGNING_KEY_BEGIN: &str = "-----BEGIN MAST AUDIT SIGNING KEY-----";
const SIGNING_KEY_END: &str = "-----END MAST AUDIT SIGNING KEY-----";
const MAX_SIGNING_KEY_FILE_BYTES: usize = 8192;

const ED25519_SEED_LEN: usize = 32;
const MLDSA65_SEED_LEN: usize = 32;
const ED25519_PK_LEN: usize = 32;
const MLDSA65_PK_LEN: usize = 1952;
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_SIG_LEN: usize = 3309;
pub const HYBRID_ED25519_MLDSA65_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Exported JSON representation of an [`AuditVerifyingKey`], shared by the CLI and HTTP API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditVerifyingKeyDocument {
    pub v: u16,
    pub suite_id: AuditSignatureSuiteId,
    pub key_id: String,
    pub public_key: String,
}

/// Public verifying half of a MAST hybrid audit checkpoint signing key.
#[derive(Clone)]
pub struct AuditVerifyingKey {
    suite_id: AuditSignatureSuiteId,
    key_id: String,
    public_key: String,
    ed25519: Ed25519VerifyingKey,
    mldsa65: Box<MlDsaVerifyingKey<MlDsa65>>,
}

impl PartialEq for AuditVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.suite_id == other.suite_id
            && self.key_id == other.key_id
            && self.public_key == other.public_key
    }
}

impl Eq for AuditVerifyingKey {}

impl fmt::Debug for AuditVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditVerifyingKey")
            .field("suite_id", &self.suite_id)
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl AuditVerifyingKey {
    fn from_components(
        suite_id: AuditSignatureSuiteId,
        ed25519: Ed25519VerifyingKey,
        mldsa65: MlDsaVerifyingKey<MlDsa65>,
    ) -> MastResult<Self> {
        if suite_id != SUITE_V1 || ed25519.is_weak() {
            return Err(invalid_verifying_key());
        }
        let ed_bytes = ed25519.to_bytes();
        let pq_encoded = mldsa65.encode();
        let pq_bytes = pq_encoded.as_slice();
        let key_id = compute_key_id(suite_id, &ed_bytes, pq_bytes);
        let public_key = encode_public_key(suite_id, &ed_bytes, pq_bytes);
        Ok(Self {
            suite_id,
            key_id,
            public_key,
            ed25519,
            mldsa65: Box::new(mldsa65),
        })
    }

    pub fn suite_id(&self) -> AuditSignatureSuiteId {
        self.suite_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    pub fn to_document(&self) -> AuditVerifyingKeyDocument {
        AuditVerifyingKeyDocument {
            v: FORMAT_VERSION,
            suite_id: self.suite_id,
            key_id: self.key_id.clone(),
            public_key: self.public_key.clone(),
        }
    }

    /// Parses either a `mast-vk1-...` public key string or a JSON [`AuditVerifyingKeyDocument`].
    pub fn parse(raw: &str) -> MastResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(invalid_verifying_key());
        }
        if trimmed.starts_with('{') {
            let doc: AuditVerifyingKeyDocument =
                serde_json::from_str(trimmed).map_err(|_| invalid_verifying_key())?;
            if doc.v != FORMAT_VERSION {
                return Err(invalid_verifying_key());
            }
            let parsed = Self::parse_encoded(&doc.public_key)?;
            if parsed.suite_id != doc.suite_id || parsed.key_id != doc.key_id {
                return Err(invalid_verifying_key());
            }
            return Ok(parsed);
        }
        Self::parse_encoded(trimmed)
    }

    /// Loads and parses a public verifying key file (`mast-vk1-...` or exported JSON).
    pub fn load_from_file(path: &Path) -> MastResult<Self> {
        let raw = fs::read_to_string(path).map_err(|_| {
            MastError::Validation(format!(
                "could not read audit verifying key {}",
                path.display()
            ))
        })?;
        Self::parse(&raw)
    }

    fn parse_encoded(encoded: &str) -> MastResult<Self> {
        let body = encoded
            .strip_prefix(AUDIT_VERIFYING_KEY_PREFIX)
            .ok_or_else(invalid_verifying_key)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| invalid_verifying_key())?;
        if bytes.len() < 4 {
            return Err(invalid_verifying_key());
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != FORMAT_VERSION {
            return Err(invalid_verifying_key());
        }
        let suite_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let header_end = 4usize
            .checked_add(suite_len)
            .ok_or_else(invalid_verifying_key)?;
        let suite_raw = bytes
            .get(4..header_end)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(invalid_verifying_key)?;
        let suite_id = AuditSignatureSuiteId::parse(suite_raw).ok_or_else(invalid_verifying_key)?;
        let key_material = bytes.get(header_end..).ok_or_else(invalid_verifying_key)?;
        match suite_id {
            AuditSignatureSuiteId::Ed25519MlDsa65V1 => {
                if key_material.len() != ED25519_PK_LEN + MLDSA65_PK_LEN {
                    return Err(invalid_verifying_key());
                }
                let (ed_slice, pq_slice) = key_material.split_at(ED25519_PK_LEN);
                let ed_bytes: &[u8; ED25519_PK_LEN] =
                    ed_slice.try_into().map_err(|_| invalid_verifying_key())?;
                let ed25519 = Ed25519VerifyingKey::from_bytes(ed_bytes)
                    .map_err(|_| invalid_verifying_key())?;
                if ed25519.is_weak() || ed25519.as_bytes() != ed_bytes {
                    return Err(invalid_verifying_key());
                }
                let pq_enc = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(pq_slice)
                    .map_err(|_| invalid_verifying_key())?;
                let mldsa65 = MlDsaVerifyingKey::<MlDsa65>::decode(&pq_enc);
                if mldsa65.encode().as_slice() != pq_slice {
                    return Err(invalid_verifying_key());
                }
                Self::from_components(suite_id, ed25519, mldsa65)
            }
        }
    }

    /// Fail-closed hybrid verification: BOTH Ed25519 (`verify_strict`) AND ML-DSA-65 must verify.
    pub fn verify_checkpoint(
        &self,
        claim: &AuditCheckpointClaim,
        signature: &[u8],
    ) -> MastResult<()> {
        if claim.suite_id != self.suite_id || claim.key_id != self.key_id {
            return Err(invalid_signature());
        }
        let message = claim.canonical_signing_bytes()?;
        match self.suite_id {
            AuditSignatureSuiteId::Ed25519MlDsa65V1 => {
                if signature.len() != HYBRID_ED25519_MLDSA65_SIG_LEN {
                    return Err(invalid_signature());
                }
                let (ed_bytes, pq_bytes) = signature.split_at(ED25519_SIG_LEN);
                let ed_sig =
                    Ed25519Signature::from_slice(ed_bytes).map_err(|_| invalid_signature())?;
                let pq_sig = MlDsaSignature::<MlDsa65>::try_from(pq_bytes)
                    .map_err(|_| invalid_signature())?;
                let ed_ok = self.ed25519.verify_strict(&message, &ed_sig).is_ok();
                let pq_ok = Verifier::verify(&*self.mldsa65, &message, &pq_sig).is_ok();
                if !(ed_ok && pq_ok) {
                    return Err(invalid_signature());
                }
                Ok(())
            }
        }
    }

    /// Verifies a base64url-encoded hybrid checkpoint signature.
    pub fn verify_checkpoint_base64(
        &self,
        claim: &AuditCheckpointClaim,
        signature_b64: &str,
    ) -> MastResult<()> {
        let bytes = decode_signature_base64(signature_b64)?;
        self.verify_checkpoint(claim, &bytes)
    }
}

/// Canonical domain-separated claim signed for a live or archived Audit Log checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpointClaim {
    pub suite_id: AuditSignatureSuiteId,
    pub key_id: String,
    pub seq: i64,
    pub event_hash_hex: String,
    pub kind: AuditCheckpointKind,
    pub archive_sha256_hex: Option<String>,
    pub signed_at: i64,
}

impl AuditCheckpointClaim {
    pub fn live(
        suite_id: AuditSignatureSuiteId,
        key_id: impl Into<String>,
        seq: i64,
        event_hash: &[u8],
        signed_at: i64,
    ) -> MastResult<Self> {
        if event_hash.len() != AUDIT_HASH_LEN {
            return Err(MastError::Validation(
                "invalid audit event hash length".into(),
            ));
        }
        let claim = Self {
            suite_id,
            key_id: key_id.into(),
            seq,
            event_hash_hex: hex::encode(event_hash),
            kind: AuditCheckpointKind::Live,
            archive_sha256_hex: None,
            signed_at,
        };
        claim.validate()?;
        Ok(claim)
    }

    pub fn archive(
        suite_id: AuditSignatureSuiteId,
        key_id: impl Into<String>,
        seq: i64,
        event_hash: &[u8],
        archive_sha256: &[u8],
        signed_at: i64,
    ) -> MastResult<Self> {
        if event_hash.len() != AUDIT_HASH_LEN || archive_sha256.len() != 32 {
            return Err(MastError::Validation(
                "invalid archive checkpoint digest length".into(),
            ));
        }
        let claim = Self {
            suite_id,
            key_id: key_id.into(),
            seq,
            event_hash_hex: hex::encode(event_hash),
            kind: AuditCheckpointKind::Archive,
            archive_sha256_hex: Some(hex::encode(archive_sha256)),
            signed_at,
        };
        claim.validate()?;
        Ok(claim)
    }

    pub fn validate(&self) -> MastResult<()> {
        if self.seq <= 0 {
            return Err(MastError::Validation(
                "audit checkpoint sequence must be positive".into(),
            ));
        }
        if !is_lower_hex(&self.key_id, 64) {
            return Err(MastError::Validation(
                "invalid audit signing key_id fingerprint".into(),
            ));
        }
        if !is_lower_hex(&self.event_hash_hex, 128) {
            return Err(MastError::Validation(
                "invalid audit checkpoint event_hash_hex".into(),
            ));
        }
        match (self.kind, &self.archive_sha256_hex) {
            (AuditCheckpointKind::Live, None) => Ok(()),
            (AuditCheckpointKind::Archive, Some(digest)) if is_lower_hex(digest, 64) => Ok(()),
            (AuditCheckpointKind::Live, Some(_)) => Err(MastError::Validation(
                "live audit checkpoint must not carry archive_sha256_hex".into(),
            )),
            (AuditCheckpointKind::Archive, _) => Err(MastError::Validation(
                "archive audit checkpoint requires a 64-hex archive_sha256_hex".into(),
            )),
        }
    }

    /// Length-framed canonical payload bound to `mast.audit-checkpoint.v1`.
    pub fn canonical_signing_bytes(&self) -> MastResult<Vec<u8>> {
        self.validate()?;
        let (has_archive, archive_hex): (&[u8], &[u8]) = match &self.archive_sha256_hex {
            Some(digest) => (&[1], digest.as_bytes()),
            None => (&[0], b""),
        };
        Ok(framed(&[
            CHECKPOINT_SIGNING_DOMAIN,
            self.suite_id.as_str().as_bytes(),
            self.key_id.as_bytes(),
            &self.seq.to_be_bytes(),
            self.event_hash_hex.as_bytes(),
            self.kind.as_str().as_bytes(),
            has_archive,
            archive_hex,
            &self.signed_at.to_be_bytes(),
        ]))
    }
}

/// Private hybrid Ed25519 + ML-DSA-65 signing keypair stored on disk (`0600`) outside SQLite.
///
/// Seeds and expanded key structures zeroize automatically on drop, and `Debug` never formats
/// private key material.
pub struct AuditSigningKey {
    ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    mldsa65_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    ed25519: Ed25519SigningKey,
    mldsa65: Box<MlDsaSigningKey<MlDsa65>>,
    verifying_key: AuditVerifyingKey,
}

impl ZeroizeOnDrop for AuditSigningKey {}

impl fmt::Debug for AuditSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditSigningKey")
            .field("suite_id", &self.verifying_key.suite_id())
            .field("key_id", &self.verifying_key.key_id())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredSigningKeyPayload {
    v: u16,
    #[zeroize(skip)]
    suite_id: AuditSignatureSuiteId,
    key_id: String,
    ed25519_seed: [u8; ED25519_SEED_LEN],
    mldsa65_seed: [u8; MLDSA65_SEED_LEN],
}

impl AuditSigningKey {
    /// Generates a fresh CSPRNG hybrid `Ed25519 + ML-DSA-65` signing keypair.
    pub fn generate() -> Self {
        loop {
            let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
            let mut pq_seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
            OsRng.fill_bytes(&mut *ed_seed);
            OsRng.fill_bytes(&mut *pq_seed);
            if let Ok(key) = Self::from_seeds(SUITE_V1, ed_seed, pq_seed) {
                return key;
            }
        }
    }

    fn from_seeds(
        suite_id: AuditSignatureSuiteId,
        ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
        mldsa65_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    ) -> MastResult<Self> {
        if suite_id != SUITE_V1 {
            return Err(invalid_signing_key());
        }
        let ed25519 = Ed25519SigningKey::from_bytes(&ed25519_seed);
        let mut raw_pq_seed = MlDsaSeed::from(*mldsa65_seed);
        let mldsa65 = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&raw_pq_seed));
        raw_pq_seed.zeroize();
        let verifying_key = AuditVerifyingKey::from_components(
            suite_id,
            ed25519.verifying_key(),
            Keypair::verifying_key(&*mldsa65),
        )?;
        Ok(Self {
            ed25519_seed,
            mldsa65_seed,
            ed25519,
            mldsa65,
            verifying_key,
        })
    }

    pub fn suite_id(&self) -> AuditSignatureSuiteId {
        self.verifying_key.suite_id()
    }

    pub fn key_id(&self) -> &str {
        self.verifying_key.key_id()
    }

    pub fn verifying_key(&self) -> &AuditVerifyingKey {
        &self.verifying_key
    }

    /// Signs a validated [`AuditCheckpointClaim`] and self-verifies both hybrid components.
    pub fn sign_claim(&self, claim: &AuditCheckpointClaim) -> MastResult<Vec<u8>> {
        if claim.suite_id != self.suite_id() || claim.key_id != self.key_id() {
            return Err(crypto_error(
                "audit checkpoint claim does not match signing key identity",
            ));
        }
        let message = claim.canonical_signing_bytes()?;
        let ed_sig: Ed25519Signature = Signer::sign(&self.ed25519, &message);
        let pq_sig: MlDsaSignature<MlDsa65> = Signer::try_sign(&*self.mldsa65, &message)
            .map_err(|_| crypto_error("ML-DSA-65 checkpoint signing failed"))?;
        let pq_encoded = pq_sig.encode();
        let mut combined = Vec::with_capacity(HYBRID_ED25519_MLDSA65_SIG_LEN);
        combined.extend_from_slice(&ed_sig.to_bytes());
        combined.extend_from_slice(pq_encoded.as_slice());
        // Fault-injection defense: never emit a signature that fails strict hybrid verification.
        self.verifying_key.verify_checkpoint(claim, &combined)?;
        Ok(combined)
    }

    pub fn sign_live_checkpoint(
        &self,
        seq: i64,
        event_hash: &[u8],
        signed_at: i64,
    ) -> MastResult<AuditCheckpointSignature> {
        let claim =
            AuditCheckpointClaim::live(self.suite_id(), self.key_id(), seq, event_hash, signed_at)?;
        let signature = self.sign_claim(&claim)?;
        Ok(AuditCheckpointSignature {
            suite_id: self.suite_id(),
            key_id: self.key_id().to_owned(),
            public_key: self.verifying_key.public_key().to_owned(),
            signature,
            signed_at,
        })
    }

    pub fn sign_archive_checkpoint(
        &self,
        seq: i64,
        event_hash: &[u8],
        archive_sha256: &[u8],
        signed_at: i64,
    ) -> MastResult<AuditCheckpointSignature> {
        let claim = AuditCheckpointClaim::archive(
            self.suite_id(),
            self.key_id(),
            seq,
            event_hash,
            archive_sha256,
            signed_at,
        )?;
        let signature = self.sign_claim(&claim)?;
        Ok(AuditCheckpointSignature {
            suite_id: self.suite_id(),
            key_id: self.key_id().to_owned(),
            public_key: self.verifying_key.public_key().to_owned(),
            signature,
            signed_at,
        })
    }

    /// Serializes this signing key into its armored `0600` file representation.
    pub fn to_armored_string(&self) -> Zeroizing<String> {
        let payload = StoredSigningKeyPayload {
            v: FORMAT_VERSION,
            suite_id: self.suite_id(),
            key_id: self.key_id().to_owned(),
            ed25519_seed: *self.ed25519_seed,
            mldsa65_seed: *self.mldsa65_seed,
        };
        let json = Zeroizing::new(
            serde_json::to_vec(&payload).expect("signing key serialization is infallible"),
        );
        let encoded_len = base64::encoded_len(json.len(), false).expect("bounded key size");
        let mut secret_line = Zeroizing::new(String::with_capacity(
            AUDIT_SIGNING_SECRET_KEY_PREFIX.len() + encoded_len,
        ));
        secret_line.push_str(AUDIT_SIGNING_SECRET_KEY_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&*json, &mut secret_line);
        Zeroizing::new(format!(
            "{SIGNING_KEY_BEGIN}\n{}\n{SIGNING_KEY_END}\n",
            *secret_line
        ))
    }

    /// Parses an armored signing key file and verifies that the embedded `key_id` matches the
    /// derived hybrid verifying key.
    pub fn from_armored_str(armored: &str) -> MastResult<Self> {
        let mut lines = armored.trim().lines();
        if lines.next() != Some(SIGNING_KEY_BEGIN) {
            return Err(invalid_signing_key());
        }
        let body = lines.next().ok_or_else(invalid_signing_key)?;
        if lines.next() != Some(SIGNING_KEY_END) || lines.next().is_some() {
            return Err(invalid_signing_key());
        }
        let encoded = body
            .strip_prefix(AUDIT_SIGNING_SECRET_KEY_PREFIX)
            .ok_or_else(invalid_signing_key)?;
        let json = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| invalid_signing_key())?,
        );
        let stored: StoredSigningKeyPayload =
            serde_json::from_slice(&json).map_err(|_| invalid_signing_key())?;
        if stored.v != FORMAT_VERSION {
            return Err(invalid_signing_key());
        }
        let key = Self::from_seeds(
            stored.suite_id,
            Zeroizing::new(stored.ed25519_seed),
            Zeroizing::new(stored.mldsa65_seed),
        )?;
        if key.key_id() != stored.key_id {
            return Err(invalid_signing_key());
        }
        Ok(key)
    }
}

/// Detached signed manifest written alongside an offline Audit Log archive (`<out>.manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditArchiveManifest {
    pub v: u16,
    pub suite_id: AuditSignatureSuiteId,
    pub key_id: String,
    pub public_key: String,
    pub from_seq: i64,
    pub to_seq: i64,
    pub archived_count: i64,
    pub event_hash_hex: String,
    pub archive_sha256_hex: String,
    pub archived_at: i64,
    pub signature: String,
}

impl AuditArchiveManifest {
    pub fn from_signed_summary(
        summary: &AuditArchiveSummary,
        sig: &AuditCheckpointSignature,
    ) -> Self {
        Self {
            v: FORMAT_VERSION,
            suite_id: sig.suite_id,
            key_id: sig.key_id.clone(),
            public_key: sig.public_key.clone(),
            from_seq: summary.from_seq,
            to_seq: summary.to_seq,
            archived_count: summary.archived_count,
            event_hash_hex: hex::encode(&summary.event_hash),
            archive_sha256_hex: hex::encode(&summary.archive_sha256),
            archived_at: sig.signed_at,
            signature: encode_signature_base64(&sig.signature),
        }
    }

    pub fn claim(&self) -> AuditCheckpointClaim {
        AuditCheckpointClaim {
            suite_id: self.suite_id,
            key_id: self.key_id.clone(),
            seq: self.to_seq,
            event_hash_hex: self.event_hash_hex.clone(),
            kind: AuditCheckpointKind::Archive,
            archive_sha256_hex: Some(self.archive_sha256_hex.clone()),
            signed_at: self.archived_at,
        }
    }

    /// Verifies that `summary` matches every manifest field and that the hybrid Ed25519 + ML-DSA-65
    /// signature verifies under `pinned_key` (or under the self-consistent manifest public key when
    /// no external `--verifying-key` was provided).
    pub fn verify(
        &self,
        summary: &AuditArchiveSummary,
        pinned_key: Option<&AuditVerifyingKey>,
    ) -> MastResult<()> {
        if self.v != FORMAT_VERSION {
            return Err(MastError::Validation(
                "unsupported audit archive manifest version".into(),
            ));
        }
        if self.from_seq != summary.from_seq
            || self.to_seq != summary.to_seq
            || self.archived_count != summary.archived_count
            || self.event_hash_hex != hex::encode(&summary.event_hash)
            || self.archive_sha256_hex != hex::encode(&summary.archive_sha256)
        {
            return Err(MastError::Validation(
                "audit archive manifest does not match archive contents".into(),
            ));
        }
        let manifest_vk = AuditVerifyingKey::parse(&self.public_key)?;
        if manifest_vk.suite_id() != self.suite_id || manifest_vk.key_id() != self.key_id {
            return Err(MastError::Validation(
                "audit archive manifest key metadata mismatch".into(),
            ));
        }
        let verifier = match pinned_key {
            Some(expected) => {
                if expected != &manifest_vk {
                    return Err(MastError::Crypto(
                        "audit archive manifest was not signed by the supplied verifying key"
                            .into(),
                    ));
                }
                expected
            }
            None => &manifest_vk,
        };
        verifier.verify_checkpoint_base64(&self.claim(), &self.signature)
    }
}

pub fn encode_signature_base64(signature: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(signature)
}

pub fn decode_signature_base64(encoded: &str) -> MastResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|_| invalid_signature())
}

/// Default audit signing key location (`<db dir>/mast-audit-signing.key`) when not overridden by
/// `--audit-signing-key` or `MAST_AUDIT_SIGNING_KEY`.
pub fn default_audit_signing_key_path(db_path: &Path) -> std::path::PathBuf {
    db_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("mast-audit-signing.key")
}

/// Loads an existing `0600` audit signing key file, or atomically generates and persists a new one
/// if the path does not exist. Fails closed if the file exists and is corrupt, unreadable, a
/// symlink, or accessible to group/other on Unix.
pub fn load_or_create_audit_signing_key(path: &Path) -> MastResult<AuditSigningKey> {
    match fs::symlink_metadata(path) {
        Ok(_) => load_audit_signing_key(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => create_audit_signing_key(path)
            .map_err(|_| crypto_error("could not create a valid audit signing key file")),
        Err(_) => Err(crypto_error(
            "could not inspect audit signing key file metadata",
        )),
    }
}

/// Loads an existing `0600` audit signing key file without auto-creating it.
pub fn load_audit_signing_key(path: &Path) -> MastResult<AuditSigningKey> {
    load_signing_key_io(path)
        .map_err(|_| crypto_error("could not load a valid audit signing key file"))
}

fn load_signing_key_io(path: &Path) -> io::Result<AuditSigningKey> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() > MAX_SIGNING_KEY_FILE_BYTES as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.dev() != opened.dev()
            || metadata.ino() != opened.ino()
            || opened.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(opened.len() as usize));
    file.take((MAX_SIGNING_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIGNING_KEY_FILE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    AuditSigningKey::from_armored_str(text).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn create_audit_signing_key(path: &Path) -> io::Result<AuditSigningKey> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let key = AuditSigningKey::generate();
    let armored = key.to_armored_string();
    let temp = path.with_file_name(format!(".mast-audit-signing-key-{}", VaultId::new()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(&temp)?;
    let published = (|| {
        file.write_all(armored.as_bytes())?;
        file.sync_all()?;
        fs::hard_link(&temp, path)
    })();
    drop(file);
    let cleanup = fs::remove_file(&temp);
    match published {
        Ok(()) => {
            cleanup?;
            #[cfg(unix)]
            {
                let directory = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty());
                File::open(directory.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
            }
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            cleanup?;
            load_signing_key_io(path)
        }
        Err(error) => {
            let _ = cleanup;
            Err(error)
        }
    }
}

fn compute_key_id(suite_id: AuditSignatureSuiteId, ed_pk: &[u8], pq_pk: &[u8]) -> String {
    let payload = framed(&[
        VERIFYING_KEY_FINGERPRINT_DOMAIN,
        suite_id.as_str().as_bytes(),
        ed_pk,
        pq_pk,
    ]);
    hex::encode(Sha256::digest(payload))
}

fn encode_public_key(suite_id: AuditSignatureSuiteId, ed_pk: &[u8], pq_pk: &[u8]) -> String {
    let suite_bytes = suite_id.as_str().as_bytes();
    let suite_len = u16::try_from(suite_bytes.len()).expect("short static suite name");
    let mut raw = Vec::with_capacity(4 + suite_bytes.len() + ed_pk.len() + pq_pk.len());
    raw.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    raw.extend_from_slice(&suite_len.to_be_bytes());
    raw.extend_from_slice(suite_bytes);
    raw.extend_from_slice(ed_pk);
    raw.extend_from_slice(pq_pk);
    format!(
        "{AUDIT_VERIFYING_KEY_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(raw)
    )
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid_verifying_key() -> MastError {
    crypto_error("invalid audit verifying key")
}

fn invalid_signing_key() -> MastError {
    crypto_error("invalid audit signing key")
}

fn invalid_signature() -> MastError {
    crypto_error("invalid hybrid audit checkpoint signature")
}
