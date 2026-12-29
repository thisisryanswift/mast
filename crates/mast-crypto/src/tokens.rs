use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use mast_core::{ACTION_TOKEN_PREFIX, AGENT_TOKEN_PREFIX, SecretString};
use rand::{Rng, RngCore, distributions::Alphanumeric, rngs::OsRng};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const PREFIX_LEN: usize = 12;
const TOKEN_BYTES: usize = 32;
const ENCODED_LEN: usize = 43;

#[derive(Debug)]
pub struct GeneratedToken {
    pub plaintext: SecretString,
    pub prefix: String,
    pub hash: Vec<u8>,
}

pub fn generate_agent_token() -> GeneratedToken {
    let prefix: String = OsRng
        .sample_iter(Alphanumeric)
        .take(PREFIX_LEN)
        .map(char::from)
        .collect();
    let mut token = String::with_capacity(AGENT_TOKEN_PREFIX.len() + PREFIX_LEN + 1 + ENCODED_LEN);
    token.push_str(AGENT_TOKEN_PREFIX);
    token.push_str(&prefix);
    token.push('_');
    append_token_secret(&mut token);
    let hash = Sha512::digest(&token).to_vec();
    GeneratedToken {
        plaintext: SecretString::new(token),
        prefix,
        hash,
    }
}

pub fn parse_agent_token_prefix(token: &str) -> Option<String> {
    agent_token_prefix(token).map(str::to_owned)
}

pub fn verify_agent_token(token: &str, expected_hash: &[u8]) -> bool {
    agent_token_prefix(token).is_some()
        && bool::from(Sha512::digest(token).as_slice().ct_eq(expected_hash))
}

pub fn generate_session_token() -> (SecretString, Vec<u8>) {
    let mut token = String::with_capacity(ENCODED_LEN);
    append_token_secret(&mut token);
    let hash = Sha512::digest(&token).to_vec();
    (SecretString::new(token), hash)
}

/// A single-use quick-action token (`mast_act_<base64url>`) and its SHA-512 digest.
pub fn generate_action_token() -> (SecretString, Vec<u8>) {
    let mut token = String::with_capacity(ACTION_TOKEN_PREFIX.len() + ENCODED_LEN);
    token.push_str(ACTION_TOKEN_PREFIX);
    append_token_secret(&mut token);
    let hash = Sha512::digest(&token).to_vec();
    (SecretString::new(token), hash)
}

/// The digest to look up for a well-formed `mast_act_...` token, else `None`.
pub fn hash_action_token(token: &str) -> Option<Vec<u8>> {
    is_token_secret(token.strip_prefix(ACTION_TOKEN_PREFIX)?)
        .then(|| Sha512::digest(token).to_vec())
}

fn append_token_secret(token: &mut String) {
    let mut secret = Zeroizing::new([0; TOKEN_BYTES]);
    OsRng.fill_bytes(&mut *secret);
    URL_SAFE_NO_PAD.encode_string(secret.as_slice(), token);
}

fn agent_token_prefix(token: &str) -> Option<&str> {
    let (prefix, secret) = token.strip_prefix(AGENT_TOKEN_PREFIX)?.split_once('_')?;
    if prefix.len() != PREFIX_LEN || !prefix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    is_token_secret(secret).then_some(prefix)
}

fn is_token_secret(secret: &str) -> bool {
    let mut decoded = Zeroizing::new([0; TOKEN_BYTES]);
    secret.len() == ENCODED_LEN
        && URL_SAFE_NO_PAD.decode_slice(secret, &mut *decoded) == Ok(TOKEN_BYTES)
}
