//! RFC 6238 TOTP (6 digits, 30s period, HMAC-SHA1 for universal authenticator app
//! compatibility) and single-use SHA-512 hashed MFA recovery codes.

use std::fmt;

use mast_core::{SecretString, UserId};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Standard TOTP period in seconds (RFC 6238).
pub const TOTP_PERIOD_SECS: u64 = 30;
/// Standard TOTP code length (6 decimal digits).
pub const TOTP_DIGITS: u32 = 6;
/// Raw TOTP secret size in bytes (160 bits per RFC 4226 / RFC 6238).
pub const TOTP_SECRET_LEN: usize = 20;
/// Number of single-use recovery codes issued per enrollment/regeneration.
pub const MFA_RECOVERY_CODE_COUNT: usize = 10;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Unambiguous uppercase 32-symbol alphabet (no 0/O, 1/I/L) for human-readable recovery codes.
const RECOVERY_ALPHABET_32: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A 160-bit TOTP shared secret, zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpSecret(Vec<u8>);

impl TotpSecret {
    pub fn generate() -> Self {
        let mut bytes = vec![0u8; TOTP_SECRET_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn to_base32(&self) -> SecretString {
        SecretString::new(base32_encode(&self.0))
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret([REDACTED])")
    }
}

/// Builds a standard `otpauth://totp/...` URI for QR code / authenticator app import.
pub fn totp_otpauth_uri(issuer: &str, account: &str, secret: &TotpSecret) -> SecretString {
    let encoded_issuer = percent_encode_uri(issuer);
    let encoded_account = percent_encode_uri(account);
    let b32 = secret.to_base32();
    SecretString::new(format!(
        "otpauth://totp/{encoded_issuer}:{encoded_account}?secret={}&issuer={encoded_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}",
        b32.expose_secret()
    ))
}

/// Computes the 6-digit RFC 6238 TOTP code for `secret` at integer `step = unix_secs / 30`.
pub fn totp_code_for_step(secret: &[u8], step: i64) -> String {
    let counter = (step.max(0) as u64).to_be_bytes();
    let mac = hmac_sha1(secret, &counter);
    let offset = (mac[19] & 0x0f) as usize;
    let bin_code = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let otp = bin_code % 1_000_000;
    format!("{otp:06}")
}

/// Verifies a user-supplied 6-digit TOTP code against `now_ms` with `skew` steps
/// of clock tolerance (typically `skew = 1`, i.e., ±30s).
///
/// Returns `Some(matched_step)` when valid, or `None` when invalid. Always compares
/// every candidate step in constant time.
pub fn verify_totp_code(secret: &[u8], code: &str, now_ms: i64, skew: i64) -> Option<i64> {
    let cleaned: String = code
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if cleaned.len() != TOTP_DIGITS as usize || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = now_ms.div_euclid((TOTP_PERIOD_SECS * 1000) as i64);
    let mut matched: Option<i64> = None;
    for delta in -skew..=skew {
        let step = current_step.saturating_add(delta);
        if step < 0 {
            continue;
        }
        let expected = totp_code_for_step(secret, step);
        if bool::from(expected.as_bytes().ct_eq(cleaned.as_bytes())) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// Generates `MFA_RECOVERY_CODE_COUNT` fresh single-use recovery codes in `XXXX-XXXX-XXXX`
/// format (12 symbols × 5 bits = 60 bits of CSPRNG entropy per code).
pub fn generate_recovery_codes() -> Vec<SecretString> {
    let mut codes = Vec::with_capacity(MFA_RECOVERY_CODE_COUNT);
    let mut raw = [0u8; 12];
    for _ in 0..MFA_RECOVERY_CODE_COUNT {
        OsRng.fill_bytes(&mut raw);
        let mut s = String::with_capacity(14);
        for (idx, byte) in raw.iter().enumerate() {
            if idx == 4 || idx == 8 {
                s.push('-');
            }
            s.push(RECOVERY_ALPHABET_32[usize::from(*byte & 0x1f)] as char);
        }
        codes.push(SecretString::new(s));
    }
    raw.zeroize();
    codes
}

/// Normalizes and hashes a recovery code with SHA-512 domain-separated by `user_id`.
/// Returns `None` if the input does not look like a 12-character recovery code.
pub fn hash_recovery_code(user_id: &UserId, raw_code: &str) -> Option<Vec<u8>> {
    let normalized: String = raw_code
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if normalized.len() != 12
        || !normalized
            .bytes()
            .all(|b| RECOVERY_ALPHABET_32.contains(&b))
    {
        return None;
    }
    let mut hasher = Sha512::new();
    hasher.update(b"mast:mfa_recovery:v1:");
    hasher.update(user_id.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(normalized.as_bytes());
    Some(hasher.finalize().to_vec())
}

/// RFC 4648 unpadded uppercase Base32 encoding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn percent_encode_uri(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// RFC 2104 HMAC-SHA1 (used solely for RFC 6238 TOTP authenticator app compatibility).
fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = sha1(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(message);
    let inner_hash = sha1(&inner_input);
    inner_input.zeroize();

    let mut outer_input = [0u8; BLOCK_SIZE + 20];
    outer_input[..BLOCK_SIZE].copy_from_slice(&opad);
    outer_input[BLOCK_SIZE..].copy_from_slice(&inner_hash);
    let result = sha1(&outer_input);

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer_input.zeroize();
    result
}

/// FIPS 180-4 SHA-1 (used strictly inside RFC 6238 HMAC-SHA1 TOTP).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    padded.zeroize();
    w.zeroize();

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_2202_hmac_sha1_vectors() {
        // Test Case 2 from RFC 2202: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex::encode(mac), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn rfc_6238_sha1_totp_vectors() {
        // RFC 6238 Appendix B test secret = ASCII "12345678901234567890"
        let secret = b"12345678901234567890";
        // Expected 6-digit suffixes of the RFC 6238 8-digit SHA-1 vectors:
        assert_eq!(totp_code_for_step(secret, 59 / 30), "287082");
        assert_eq!(totp_code_for_step(secret, 1_111_111_109 / 30), "081804");
        assert_eq!(totp_code_for_step(secret, 1_111_111_111 / 30), "050471");
        assert_eq!(totp_code_for_step(secret, 1_234_567_890 / 30), "005924");
        assert_eq!(totp_code_for_step(secret, 2_000_000_000 / 30), "279037");
    }

    #[test]
    fn rfc_4648_base32_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn verify_totp_respects_skew_and_rejects_bad_input() {
        let secret = TotpSecret::generate();
        let now_ms = 1_700_000_015_000;
        let step = now_ms / 30_000;
        let code_prev = totp_code_for_step(secret.as_bytes(), step - 1);
        let code_cur = totp_code_for_step(secret.as_bytes(), step);
        let code_next = totp_code_for_step(secret.as_bytes(), step + 1);
        let code_old = totp_code_for_step(secret.as_bytes(), step - 2);

        assert_eq!(
            verify_totp_code(secret.as_bytes(), &code_prev, now_ms, 1),
            Some(step - 1)
        );
        assert_eq!(
            verify_totp_code(
                secret.as_bytes(),
                &format!("{} {}", &code_cur[..3], &code_cur[3..]),
                now_ms,
                1
            ),
            Some(step)
        );
        assert_eq!(
            verify_totp_code(secret.as_bytes(), &code_next, now_ms, 1),
            Some(step + 1)
        );
        assert_eq!(
            verify_totp_code(secret.as_bytes(), &code_old, now_ms, 1),
            None
        );
        assert_eq!(
            verify_totp_code(secret.as_bytes(), "12345", now_ms, 1),
            None
        );
        assert_eq!(
            verify_totp_code(secret.as_bytes(), "abcdef", now_ms, 1),
            None
        );
    }

    #[test]
    fn recovery_codes_format_normalize_and_domain_separate() {
        let u1 = UserId::new();
        let u2 = UserId::new();
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), MFA_RECOVERY_CODE_COUNT);
        let raw = codes[0].expose_secret();
        assert_eq!(raw.len(), 14);
        assert_eq!(&raw[4..5], "-");
        assert_eq!(&raw[9..10], "-");

        let h1 = hash_recovery_code(&u1, raw).expect("valid code");
        let h1_lower = hash_recovery_code(&u1, &raw.to_lowercase().replace('-', " "))
            .expect("normalized code");
        let h2 = hash_recovery_code(&u2, raw).expect("valid code");
        assert_eq!(h1, h1_lower);
        assert_ne!(h1, h2);
        assert_eq!(hash_recovery_code(&u1, "short"), None);
    }
}
