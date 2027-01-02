//! Direct WebAuthn Passkey assertion verification and `X-MAST-Approval-Proof` construction
//! for `once_passkey` Approval Requests (`mast.approval-proof.v1`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_core::*;
use mast_jit::{ApprovalProofChallenge, ApprovalProofEnvelope};
use mast_store::{PasskeyUse, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use webauthn_rs::Webauthn;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

fn failed() -> ApiError {
    ApiError::unauthorized("Passkey verification failed")
}

/// Computes the `aud` binding of an approval proof for `service`.
///
/// Services with an HTTP(S) `upstream_url` bind to the RFC 6454 ASCII origin
/// (`scheme://host[:non_default_port]`), preventing cross-service or cross-host replay.
/// Broker-local Services without an `upstream_url` (e.g. `generic_secret`) bind to
/// `urn:mast:service:<service_id>`.
pub fn service_proof_audience(service: &Service) -> ApiResult<String> {
    if let Some(raw_url) = service.upstream_url.as_deref() {
        let url = Url::parse(raw_url)
            .map_err(|_| ApiError::validation("Service upstream_url is not a valid URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err(ApiError::validation(
                "Service upstream_url must be an http(s) URL with a host",
            ));
        }
        Ok(url.origin().ascii_serialization())
    } else {
        Ok(format!("urn:mast:service:{}", service.id))
    }
}

/// Builds browser `PublicKeyCredentialRequestOptions` (`publicKey`) bound to the deterministic
/// `SHA-256` challenge of `proof_challenge` with `userVerification: "required"`.
pub fn build_request_options(
    webauthn: &Webauthn,
    rp_id: &str,
    passkeys: &[Passkey],
    challenge_sha256: &[u8; 32],
) -> ApiResult<Value> {
    let (options, _) = webauthn
        .start_passkey_authentication(passkeys)
        .map_err(|_| failed())?;
    let mut public_key =
        serde_json::to_value(&options.public_key).map_err(|_| ApiError::internal())?;
    public_key["challenge"] = json!(URL_SAFE_NO_PAD.encode(challenge_sha256));
    public_key["rpId"] = json!(rp_id);
    public_key["userVerification"] = json!("required");
    public_key["timeout"] = json!(60_000);
    Ok(public_key)
}

/// Directly verifies a WebAuthn assertion against `expected_challenge` and `user_id`'s registered
/// Passkeys, enforcing `UP=1`, `UV=1`, `rpIdHash`, exact origin, sign-counter monotonicity, and
/// COSE cryptographic signature.
///
/// Returns `(base64url_encoded_proof_header, PasskeyUse)`.
pub async fn verify_passkey_approval_assertion(
    state: &AppState,
    user_id: &UserId,
    challenge: &ApprovalProofChallenge,
    expected_challenge: &[u8; 32],
    passkeys: Vec<UserPasskey>,
    credential: &PublicKeyCredential,
) -> ApiResult<(String, PasskeyUse)> {
    if credential.type_ != "public-key" {
        return Err(failed());
    }
    let cred_id = URL_SAFE_NO_PAD
        .decode(&credential.id)
        .map_err(|_| failed())?;
    if cred_id.is_empty() || credential.raw_id.as_slice() != cred_id.as_slice() {
        return Err(failed());
    }

    // Must still exist and belong to the approving User, and match the snapshot at `start`.
    let current_row = state
        .store
        .get_passkey_by_credential_id(&cred_id)
        .await?
        .filter(|row| &row.user_id == user_id);
    if current_row.is_none() {
        return Err(failed());
    }
    let snapshot_row = passkeys
        .into_iter()
        .find(|row| &row.user_id == user_id && row.credential_id == cred_id)
        .ok_or_else(failed)?;
    let stored_passkey: Passkey =
        serde_json::from_str(&snapshot_row.passkey_json).map_err(|_| failed())?;

    // 1. Verify clientDataJSON (`type == "webauthn.get"`, deterministic challenge, exact origin).
    let client_data_bytes: &[u8] = credential.response.client_data_json.as_slice();
    let client_data: ClientData =
        serde_json::from_slice(client_data_bytes).map_err(|_| failed())?;
    if client_data.type_ != "webauthn.get" || client_data.cross_origin == Some(true) {
        return Err(failed());
    }
    let client_challenge = URL_SAFE_NO_PAD
        .decode(client_data.challenge.trim_end_matches('='))
        .map_err(|_| failed())?;
    if client_challenge.len() != expected_challenge.len()
        || !bool::from(client_challenge.as_slice().ct_eq(expected_challenge))
    {
        return Err(failed());
    }
    if !state
        .allowed_origins
        .iter()
        .any(|allowed| allowed == &client_data.origin)
    {
        return Err(failed());
    }

    // 2. Verify authenticatorData (`rpIdHash`, `UP=1`, `UV=1`, backup flags, signCount).
    let auth_data_bytes: &[u8] = credential.response.authenticator_data.as_slice();
    if auth_data_bytes.len() < 37 {
        return Err(failed());
    }
    let expected_rp_hash = Sha256::digest(state.rp_id.as_bytes());
    if !bool::from(auth_data_bytes[..32].ct_eq(expected_rp_hash.as_slice())) {
        return Err(failed());
    }
    let flags = auth_data_bytes[32];
    if flags & FLAG_UP == 0 {
        return Err(failed());
    }
    if flags & FLAG_UV == 0 {
        return Err(ApiError::unauthorized(
            "Passkey user verification (UV) is required for this approval",
        ));
    }
    let backup_eligible = (flags & FLAG_BE) != 0;
    let backup_state = (flags & FLAG_BS) != 0;
    if backup_state && !backup_eligible {
        return Err(failed());
    }
    let sign_count = u32::from_be_bytes([
        auth_data_bytes[33],
        auth_data_bytes[34],
        auth_data_bytes[35],
        auth_data_bytes[36],
    ]);

    let mut passkey_value: Value =
        serde_json::from_str(&snapshot_row.passkey_json).map_err(|_| ApiError::internal())?;
    let stored_be = passkey_value["cred"]["backup_eligible"]
        .as_bool()
        .unwrap_or(false);
    if (stored_be && !backup_eligible) || (!stored_be && backup_state && !backup_eligible) {
        return Err(failed());
    }
    let stored_counter = passkey_value["cred"]["counter"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    if stored_counter > 0 && sign_count <= stored_counter {
        return Err(failed());
    }

    // 3. Verify cryptographic signature over `authenticatorData || SHA-256(clientDataJSON)`.
    let client_data_hash = Sha256::digest(client_data_bytes);
    let mut verification_data = Vec::with_capacity(auth_data_bytes.len() + 32);
    verification_data.extend_from_slice(auth_data_bytes);
    verification_data.extend_from_slice(&client_data_hash);
    let sig_bytes: &[u8] = credential.response.signature.as_slice();
    let valid_sig = stored_passkey
        .get_public_key()
        .verify_signature(sig_bytes, &verification_data)
        .unwrap_or(false);
    if !valid_sig {
        return Err(failed());
    }

    // 4. Compute atomic Passkey state update (if counter or backup flags advanced).
    let mut mutated = false;
    if sign_count > stored_counter {
        passkey_value["cred"]["counter"] = json!(sign_count);
        mutated = true;
    }
    if passkey_value["cred"]["backup_state"].as_bool() != Some(backup_state) {
        passkey_value["cred"]["backup_state"] = json!(backup_state);
        mutated = true;
    }
    if !stored_be && backup_eligible {
        passkey_value["cred"]["backup_eligible"] = json!(true);
        mutated = true;
    }
    let next_json = if mutated {
        let reparsed: Passkey =
            serde_json::from_value(passkey_value).map_err(|_| ApiError::internal())?;
        serde_json::to_string(&reparsed).map_err(|_| ApiError::internal())?
    } else {
        snapshot_row.passkey_json.clone()
    };

    // 5. Build deterministic base64url `X-MAST-Approval-Proof` wire envelope.
    let envelope = ApprovalProofEnvelope {
        v: challenge.v,
        domain: challenge.domain.clone(),
        aud: challenge.aud.clone(),
        approval_id: challenge.approval_id.clone(),
        expires_at: challenge.expires_at,
        capability: challenge.capability.clone(),
        call_hash: challenge.call_hash.clone(),
        credential_id: URL_SAFE_NO_PAD.encode(&cred_id),
        authenticator_data: URL_SAFE_NO_PAD.encode(auth_data_bytes),
        client_data_json: URL_SAFE_NO_PAD.encode(client_data_bytes),
        signature: URL_SAFE_NO_PAD.encode(sig_bytes),
    };
    let envelope_value = serde_json::to_value(&envelope).map_err(|_| ApiError::internal())?;
    let canonical_envelope = canonical_json_string(&envelope_value);
    let encoded_header = URL_SAFE_NO_PAD.encode(canonical_envelope.as_bytes());

    Ok((
        encoded_header,
        PasskeyUse {
            id: snapshot_row.id,
            previous_json: snapshot_row.passkey_json,
            next_json,
        },
    ))
}
