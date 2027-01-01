use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use argon2::password_hash::{
    Error as PasswordHashError, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use mast_core::{CryptoSuiteId, MastResult, SecretString, VaultId};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::envelope::{Key256, crypto_error, decode_envelope, key_from_secret, open, seal};

const PASSWORD_SUITE: CryptoSuiteId = CryptoSuiteId::Argon2idXChaCha20Poly1305V1;
const HOST_SUITE: CryptoSuiteId = CryptoSuiteId::HostSealedXChaCha20Poly1305V1;
const WRAPPER_PURPOSE: &[u8] = b"vault-key";

pub fn hash_password(password: &SecretString) -> MastResult<String> {
    Argon2::default()
        .hash_password(
            password.expose_secret().as_bytes(),
            &SaltString::generate(&mut OsRng),
        )
        .map(|hash| hash.to_string())
        .map_err(|_| crypto_error("password hashing failed"))
}

pub fn verify_password(password: &SecretString, phc: &str) -> MastResult<bool> {
    let parsed = PasswordHash::new(phc).map_err(|_| crypto_error("invalid password hash"))?;
    if parsed.algorithm != Algorithm::Argon2id.ident() || parsed.version != Some(19) {
        return Err(crypto_error("unsupported password hash"));
    }
    match Argon2::default().verify_password(password.expose_secret().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(PasswordHashError::Password) => Ok(false),
        Err(_) => Err(crypto_error("invalid password hash")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2KdfParams {
    pub salt: [u8; 16],
    /// Memory cost in KiB.
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2KdfParams {
    pub fn generate() -> Self {
        let mut salt = [0; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            salt,
            m: Params::DEFAULT_M_COST,
            t: Params::DEFAULT_T_COST,
            p: Params::DEFAULT_P_COST,
        }
    }
}

pub fn derive_kek_from_password(
    password: &SecretString,
    params: &Argon2KdfParams,
) -> MastResult<Key256> {
    let argon_params = Params::new(params.m, params.t, params.p, Some(32))
        .map_err(|_| crypto_error("invalid Argon2id parameters"))?;
    let mut bytes = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(
            password.expose_secret().as_bytes(),
            &params.salt,
            &mut *bytes,
        )
        .map_err(|_| crypto_error("Argon2id key derivation failed"))?;
    Ok(Key256::from_bytes(*bytes))
}

/// Derives a key for one purpose, named by `info`, from a uniformly random `master_key` with
/// HKDF-SHA512 (RFC 5869, no salt). Keys for different purposes are independent, and none tells
/// anything about `master_key`. Never for a password: see [`derive_kek_from_password`].
pub fn derive_subkey(master_key: &Key256, info: &[u8]) -> Key256 {
    let mut bytes = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(None, master_key.as_bytes())
        .expand(info, &mut *bytes)
        .expect("32 bytes are within the HKDF-SHA512 output limit");
    Key256::from_bytes(*bytes)
}

pub fn wrap_vault_key_with_password(
    password: &SecretString,
    params: &Argon2KdfParams,
    vault_id: &VaultId,
    kek_version: u32,
    vault_key: &Key256,
) -> MastResult<Vec<u8>> {
    let kek = derive_kek_from_password(password, params)?;
    seal(
        &kek,
        WRAPPER_PURPOSE,
        &PASSWORD_SUITE,
        kek_version,
        vault_id.as_str().as_bytes(),
        vault_key.as_bytes(),
    )
}

pub fn unwrap_vault_key_with_password(
    password: &SecretString,
    params: &Argon2KdfParams,
    vault_id: &VaultId,
    kek_version: u32,
    wrapped: &[u8],
) -> MastResult<Key256> {
    let kek = derive_kek_from_password(password, params)?;
    unwrap_key(&kek, &PASSWORD_SUITE, vault_id, kek_version, wrapped)
}

pub fn wrap_vault_key_with_host_key(
    host_key: &Key256,
    vault_id: &VaultId,
    kek_version: u32,
    vault_key: &Key256,
) -> MastResult<Vec<u8>> {
    seal(
        host_key,
        WRAPPER_PURPOSE,
        &HOST_SUITE,
        kek_version,
        vault_id.as_str().as_bytes(),
        vault_key.as_bytes(),
    )
}

pub fn unwrap_vault_key_with_host_key(
    host_key: &Key256,
    vault_id: &VaultId,
    kek_version: u32,
    wrapped: &[u8],
) -> MastResult<Key256> {
    unwrap_key(host_key, &HOST_SUITE, vault_id, kek_version, wrapped)
}

fn unwrap_key(
    kek: &Key256,
    suite: &CryptoSuiteId,
    vault_id: &VaultId,
    kek_version: u32,
    wrapped: &[u8],
) -> MastResult<Key256> {
    let envelope = decode_envelope(wrapped, suite)?;
    if envelope.kek_version != kek_version {
        return Err(crypto_error("Vault Key wrapper version mismatch"));
    }
    key_from_secret(&open(
        kek,
        WRAPPER_PURPOSE,
        vault_id.as_str().as_bytes(),
        &envelope,
    )?)
}

/// Load a regular host key file, or publish a complete new key atomically.
/// The parent directory must already exist and be controlled by the caller.
pub fn load_or_create_host_key(path: &Path) -> MastResult<Key256> {
    let result = match load_host_key(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => create_host_key(path),
        result => result,
    };
    result.map_err(|_| crypto_error("could not load or create a valid host key file"))
}

fn load_host_key(path: &Path) -> io::Result<Key256> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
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

    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(&mut *bytes)?;
    if file.read(&mut *Zeroizing::new([0; 1]))? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Key256::from_bytes(*bytes))
}

fn create_host_key(path: &Path) -> io::Result<Key256> {
    let key = Key256::generate();
    let temp = path.with_file_name(format!(".mast-host-key-{}", mast_core::VaultId::new()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(&temp)?;
    let published = (|| {
        file.write_all(key.as_bytes())?;
        file.sync_all()?;
        fs::hard_link(&temp, path)
    })();
    drop(file);
    let cleanup = fs::remove_file(temp);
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
            load_host_key(path)
        }
        Err(error) => Err(error),
    }
}
