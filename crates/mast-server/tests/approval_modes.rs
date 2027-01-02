//! End-to-end integration and offline verification tests for `mas-cz8i`:
//! - Per-rule `approval_mode` (`any` | `once` | `once_passkey`) validation, precedence, loosening,
//!   and stricter-of-(snapshot, current rule) enforcement.
//! - Suppression of `approve_once` quick-action tokens and refusal of `quick_decide` / session
//!   step-up `decide` for `once_passkey`.
//! - Two-step WebAuthn Passkey approval proof ceremony (`/passkey-approve/start` & `/finish`)
//!   with `UV=1` enforcement, Unlock & Approve support, single-use `X-MAST-Approval-Proof`
//!   forwarding, immediate at-rest proof clearing, and unconditional downstream header stripping.
//! - Independent offline SPKI PEM verifier (`aws-lc-rs`) validating live forwarded proofs,
//!   rejection of replay/expiry/wrong-`aud`/altered-args, and byte-for-byte match against the 2
//!   concrete test vectors documented in `docs/api-contract.md`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use mast_core::{
    ApprovalActionToken, ApprovalActionTokenId, ApprovalMode, ApprovalRequestId, ApprovalStatus,
    EphemeralLease, GrantId, LeaseId, QuickDecisionAction, compute_call_hash, now_ms,
};
use mast_jit::{ApprovalProofChallenge, PASSKEY_PROOF_WINDOW_MS};
use mast_store::{ApprovalActionTokenRepo, ApprovalRepo};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

mod common;
use common::agents::tool_call;
use common::upstreams::serve;
use common::{Harness, PASSWORD, Reply, id_of, respond, spawn};

const BOB_PASSWORD: &str = "bob-strong-passphrase-2027";
const QUICK_DECIDE: &str = "/api/v1/approvals/quick-decide";

/// Standard X.509 DER `SubjectPublicKeyInfo` prefix for uncompressed P-256 (`id-ecPublicKey` + `prime256v1`).
const P256_SPKI_DER_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

// ---------------------------------------------------------------------------
// Software ES256 WebAuthn Passkey (with controllable UV / origin / signature)
// ---------------------------------------------------------------------------

struct SoftEs256Passkey {
    key_pair: EcdsaKeyPair,
    cred_id: Vec<u8>,
    rp_id: String,
    origin: String,
    sign_count: u32,
}

impl SoftEs256Passkey {
    fn new(rp_id: &str, origin: &str, cred_id: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        Self {
            key_pair,
            cred_id: cred_id.to_vec(),
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            sign_count: 1,
        }
    }

    fn cose_es256_public_key(&self) -> Vec<u8> {
        let pub_bytes = self.key_pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x = &pub_bytes[1..33];
        let y = &pub_bytes[33..65];
        let mut out = Vec::with_capacity(80);
        out.push(0xa5);
        out.extend_from_slice(&[0x01, 0x02]); // kty: EC2 (2)
        out.extend_from_slice(&[0x03, 0x26]); // alg: ES256 (-7)
        out.extend_from_slice(&[0x20, 0x01]); // crv: P-256 (1)
        out.extend_from_slice(&[0x21, 0x58, 0x20]);
        out.extend_from_slice(x);
        out.extend_from_slice(&[0x22, 0x58, 0x20]);
        out.extend_from_slice(y);
        out
    }

    fn register_response(&self, challenge_b64: &str) -> Value {
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let cose_key = self.cose_es256_public_key();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x45); // UP | UV | AT
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_key);

        let mut att = Vec::new();
        att.push(0xa3);
        att.extend_from_slice(b"\x63fmt\x64none\x67attStmt\xa0\x68authData");
        assert!(auth_data.len() < 256);
        att.extend_from_slice(&[0x58, auth_data.len() as u8]);
        att.extend_from_slice(&auth_data);

        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att),
            }
        })
    }

    fn assert_with_options(
        &mut self,
        challenge_b64: &str,
        user_verified: bool,
        origin_override: Option<&str>,
        corrupt_sig: bool,
    ) -> Value {
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": origin_override.unwrap_or(&self.origin),
            "crossOrigin": false,
        })
        .to_string();
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let client_hash = Sha256::digest(client_data.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(if user_verified { 0x05 } else { 0x01 }); // UP=0x01, UV=0x04
        self.sign_count += 1;
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_hash);
        let rng = SystemRandom::new();
        let mut sig = self.key_pair.sign(&rng, &signed).unwrap().as_ref().to_vec();
        if corrupt_sig {
            let last = sig.len() - 1;
            sig[last] ^= 0xff;
        }
        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "signature": URL_SAFE_NO_PAD.encode(&sig),
            }
        })
    }
}

async fn register_passkey(h: &mut Harness, label: &str, soft: &SoftEs256Passkey) -> Value {
    let start = h
        .post("/auth/passkeys/register/start", json!({ "label": label }))
        .await
        .expect_status(StatusCode::OK);
    let ch_id = start["challenge_id"].as_str().unwrap();
    let webauthn_ch = start["publicKey"]["challenge"].as_str().unwrap();
    let finish = h
        .post(
            "/auth/passkeys/register/finish",
            json!({
                "challenge_id": ch_id,
                "label": label,
                "credential": soft.register_response(webauthn_ch),
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    finish["passkey"].clone()
}

// ---------------------------------------------------------------------------
// Independent Offline Upstream Verifier (uses ONLY SPKI PEM + aws-lc-rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct WireApprovalProof {
    v: u32,
    domain: String,
    aud: String,
    approval_id: String,
    expires_at: i64,
    capability: String,
    call_hash: String,
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct WireClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

/// Independently constructs MAST's canonical argument JSON per `docs/api-contract.md` §16
/// (RFC 8785 §3.2.3 UTF-16 code-unit key sorting, compact formatting, verbatim number/string
/// tokens) WITHOUT importing `mast_core::canonical_call_json_string`.
fn independent_canonical_args_json(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).unwrap()
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(independent_canonical_args_json).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            let inner: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        independent_canonical_args_json(v)
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

struct OfflineProofVerifier {
    expected_aud: String,
    expected_rp_id: String,
    allowed_origins: Vec<String>,
    /// `credential_id` (base64url) -> 65-byte uncompressed P-256 public key point extracted from SPKI PEM.
    trusted_keys: HashMap<String, Vec<u8>>,
    seen_approval_ids: HashSet<String>,
}

impl OfflineProofVerifier {
    fn new(expected_aud: &str, expected_rp_id: &str, allowed_origins: &[&str]) -> Self {
        Self {
            expected_aud: expected_aud.to_owned(),
            expected_rp_id: expected_rp_id.to_owned(),
            allowed_origins: allowed_origins.iter().map(|s| (*s).to_owned()).collect(),
            trusted_keys: HashMap::new(),
            seen_approval_ids: HashSet::new(),
        }
    }

    /// Parses a standard RFC 7468 `-----BEGIN PUBLIC KEY-----` SPKI PEM exported from MAST's
    /// `/api/v1/auth/me` (`PasskeyDto.public_key_pem`) without touching `webauthn-rs` or `openssl`.
    fn add_spki_pem_key(&mut self, credential_id_b64u: &str, spki_pem: &str) {
        let trimmed = spki_pem.trim();
        let body = trimmed
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .and_then(|s| s.strip_suffix("-----END PUBLIC KEY-----"))
            .expect("RFC 7468 SPKI PEM boundaries");
        let b64_clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let der = BASE64_STD.decode(b64_clean).expect("valid base64 SPKI DER");
        assert_eq!(der.len(), 91, "P-256 SPKI DER must be 91 bytes");
        assert_eq!(&der[..26], &P256_SPKI_DER_PREFIX, "P-256 SPKI OID header");
        assert_eq!(der[26], 0x04, "uncompressed EC point tag");
        self.trusted_keys
            .insert(credential_id_b64u.to_owned(), der[26..].to_vec());
    }

    /// Independently recomputes `call_hash` and the canonical WebAuthn challenge, checks
    /// audience/expiry/replay/origin/RP-ID/`UP=1`/`UV=1`, and verifies the ECDSA P-256 signature.
    fn verify(
        &mut self,
        header_b64u: &str,
        agent_id: &str,
        service_id: &str,
        capability: &str,
        call_args: &Value,
        now_ms: i64,
    ) -> Result<(), &'static str> {
        let canonical_args = independent_canonical_args_json(call_args);
        self.verify_canonical_bytes(
            header_b64u,
            agent_id,
            service_id,
            capability,
            canonical_args.as_bytes(),
            now_ms,
        )
    }

    fn verify_canonical_bytes(
        &mut self,
        header_b64u: &str,
        agent_id: &str,
        service_id: &str,
        capability: &str,
        canonical_args_bytes: &[u8],
        now_ms: i64,
    ) -> Result<(), &'static str> {
        let raw_json = URL_SAFE_NO_PAD
            .decode(header_b64u)
            .map_err(|_| "invalid base64url header")?;
        let proof: WireApprovalProof =
            serde_json::from_slice(&raw_json).map_err(|_| "invalid proof JSON")?;

        if proof.v != 1 || proof.domain != "mast.approval-proof.v1" {
            return Err("unsupported proof version or domain");
        }
        if proof.aud != self.expected_aud {
            return Err("aud mismatch");
        }
        if now_ms >= proof.expires_at {
            return Err("proof expired");
        }
        if proof.capability != capability {
            return Err("capability mismatch");
        }

        // Independently recompute SHA-512 call_hash over ("mast-call-v2\0" || agent_id || "\0" || service_id || "\0" || capability || "\0" || canonical_args_json).
        let mut h512 = Sha512::new();
        h512.update(b"mast-call-v2\0");
        h512.update(agent_id.as_bytes());
        h512.update(b"\0");
        h512.update(service_id.as_bytes());
        h512.update(b"\0");
        h512.update(capability.as_bytes());
        h512.update(b"\0");
        h512.update(canonical_args_bytes);
        let expected_call_hash = hex::encode(h512.finalize());
        if proof.call_hash != expected_call_hash {
            return Err("call_hash mismatch");
        }

        // Rebuild exact RFC 8785 canonical challenge JSON (keys in UTF-16 code-unit order) and SHA-256 it.
        let canonical_challenge = serde_json::to_string(&json!({
            "approval_id": proof.approval_id,
            "aud": proof.aud,
            "call_hash": proof.call_hash,
            "capability": proof.capability,
            "domain": proof.domain,
            "expires_at": proof.expires_at,
            "v": proof.v,
        }))
        .map_err(|_| "challenge serialization failed")?;
        let expected_challenge_sha256 = Sha256::digest(canonical_challenge.as_bytes());

        // Inspect WebAuthn clientDataJSON.
        let client_data_bytes = URL_SAFE_NO_PAD
            .decode(&proof.client_data_json)
            .map_err(|_| "invalid client_data_json base64url")?;
        let client_data: WireClientData =
            serde_json::from_slice(&client_data_bytes).map_err(|_| "invalid clientDataJSON")?;
        if client_data.type_ != "webauthn.get" || client_data.cross_origin == Some(true) {
            return Err("invalid WebAuthn ceremony type or crossOrigin");
        }
        if !self
            .allowed_origins
            .iter()
            .any(|o| o == &client_data.origin)
        {
            return Err("origin mismatch");
        }
        let asserted_challenge = URL_SAFE_NO_PAD
            .decode(client_data.challenge.trim_end_matches('='))
            .map_err(|_| "invalid clientDataJSON challenge")?;
        if asserted_challenge.as_slice() != expected_challenge_sha256.as_slice() {
            return Err("deterministic challenge mismatch");
        }

        // Inspect WebAuthn authenticatorData (rpIdHash, UP=1, UV=1).
        let auth_data = URL_SAFE_NO_PAD
            .decode(&proof.authenticator_data)
            .map_err(|_| "invalid authenticator_data base64url")?;
        if auth_data.len() < 37 {
            return Err("authenticator_data too short");
        }
        let expected_rp_hash = Sha256::digest(self.expected_rp_id.as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            return Err("rpIdHash mismatch");
        }
        let flags = auth_data[32];
        if (flags & 0x01) == 0 {
            return Err("UP flag missing");
        }
        if (flags & 0x04) == 0 {
            return Err("UV flag missing");
        }

        // Verify cryptographic signature against registered SPKI PEM public key.
        let pub_key_point = self
            .trusted_keys
            .get(&proof.credential_id)
            .ok_or("unknown credential_id")?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&proof.signature)
            .map_err(|_| "invalid signature base64url")?;
        let client_hash = Sha256::digest(&client_data_bytes);
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_hash);

        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pub_key_point)
            .verify(&signed, &sig_bytes)
            .map_err(|_| "signature verification failed")?;

        // Single-use replay protection keyed on approval_id.
        if !self.seen_approval_ids.insert(proof.approval_id) {
            return Err("replayed approval_id");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Mock MCP & HTTP upstreams recording X-MAST-Approval-Proof
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ObservedUpstreamCall {
    method: String,
    tool_name: Option<String>,
    proof_header: Option<String>,
}

async fn mock_mcp_upstream() -> (String, Arc<Mutex<Vec<ObservedUpstreamCall>>>) {
    let calls = Arc::new(Mutex::new(Vec::<ObservedUpstreamCall>::new()));
    let recorded = calls.clone();
    let app = axum::Router::new().route(
        "/mcp",
        axum::routing::post(
            move |headers: http::HeaderMap, axum::Json(body): axum::Json<Value>| {
                let recorded = recorded.clone();
                async move {
                    let method = body["method"].as_str().unwrap_or("").to_owned();
                    let tool_name = body["params"]["name"].as_str().map(str::to_owned);
                    let proof_header = headers
                        .get("x-mast-approval-proof")
                        .map(|v| v.to_str().unwrap().to_owned());
                    recorded.lock().unwrap().push(ObservedUpstreamCall {
                        method: method.clone(),
                        tool_name: tool_name.clone(),
                        proof_header,
                    });
                    let id = body.get("id").cloned().unwrap_or(Value::Null);
                    let resp = match method.as_str() {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": { "tools": {}, "resources": {} },
                                "serverInfo": { "name": "mock-mcp", "version": "1.0" }
                            }
                        }),
                        "notifications/initialized" => {
                            return axum::response::Response::builder()
                                .status(http::StatusCode::ACCEPTED)
                                .body(axum::body::Body::empty())
                                .unwrap();
                        }
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    { "name": "ping", "description": "Read status", "inputSchema": { "type": "object" } },
                                    { "name": "delete_record", "description": "Delete a record", "inputSchema": { "type": "object" } }
                                ]
                            }
                        }),
                        "tools/call" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("ok:{}", tool_name.unwrap_or_default()) }],
                                "isError": false
                            }
                        }),
                        "resources/read" => {
                            let uri = body["params"]["uri"].as_str().unwrap_or_default();
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "contents": [{
                                        "uri": uri,
                                        "mimeType": "text/plain",
                                        "text": "resource-ok"
                                    }]
                                }
                            })
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "method not found" }
                        }),
                    };
                    axum::response::Response::builder()
                        .status(http::StatusCode::OK)
                        .header("Content-Type", "application/json")
                        .header("mcp-session-id", "upstream-sess-1")
                        .body(axum::body::Body::from(resp.to_string()))
                        .unwrap()
                }
            },
        ),
    );
    (serve(app).await, calls)
}

async fn mock_http_upstream() -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    let proofs = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let recorded = proofs.clone();
    let app = axum::Router::new().fallback(move |headers: http::HeaderMap| {
        let recorded = recorded.clone();
        async move {
            let proof = headers
                .get("x-mast-approval-proof")
                .map(|v| v.to_str().unwrap().to_owned());
            recorded.lock().unwrap().push(proof);
            axum::Json(json!({ "ok": true }))
        }
    });
    (serve(app).await, proofs)
}

type ActionHeaders = Arc<Mutex<Vec<Option<String>>>>;

async fn ntfy_actions_receiver() -> (String, ActionHeaders) {
    let seen = ActionHeaders::default();
    let recorded = seen.clone();
    let app = axum::Router::new().route(
        "/{topic}",
        axum::routing::post(move |headers: http::HeaderMap| {
            let recorded = recorded.clone();
            async move {
                let actions = headers
                    .get("Actions")
                    .map(|v| v.to_str().unwrap().to_owned());
                recorded.lock().unwrap().push(actions);
            }
        }),
    );
    (serve(app).await, seen)
}

async fn nth_actions(seen: &ActionHeaders, n: usize) -> Option<String> {
    for _ in 0..200 {
        if let Some(actions) = seen.lock().unwrap().get(n) {
            return actions.clone();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("ntfy alert {n} never arrived");
}

fn button_token(actions: &str, label: &str) -> Option<String> {
    let action = actions
        .split("; ")
        .find(|a| a.starts_with(&format!("http, {label}, ")))?;
    let (_, rest) = action.split_once("headers.Authorization=Bearer ")?;
    Some(rest.split(',').next().unwrap().to_owned())
}

async fn quick_decide(h: &Harness, token: &str) -> Reply {
    let request = h.client.post(h.url(QUICK_DECIDE)).bearer_auth(token);
    Reply::read(respond(request).await).await
}

// ---------------------------------------------------------------------------
// 1. Grant API validation, round-tripping, and policy-preview loosening
// ---------------------------------------------------------------------------

#[tokio::test]
async fn grant_api_validates_approval_mode_and_reports_loosening() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let (mcp_base, _) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    h.post(&format!("/services/{service_id}/tools/sync"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    let (agent_id, _) = h.agent_with_token("bot").await;

    // Invalid approval_mode value -> 422 validation_error.
    let bad_value = h
        .try_grant(
            &agent_id,
            &service_id,
            json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": "always" }]),
        )
        .await;
    assert_eq!(bad_value.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(bad_value.body["error"]["code"], "validation_error");

    // Non-any approval_mode on allow or deny -> 422 validation_error.
    for effect in ["allow", "deny"] {
        for mode in ["once", "once_passkey"] {
            let bad = h
                .try_grant(
                    &agent_id,
                    &service_id,
                    json!([{ "capability": "delete_record", "effect": effect, "approval_mode": mode }]),
                )
                .await;
            assert_eq!(
                bad.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{effect} + {mode}"
            );
            assert_eq!(bad.body["error"]["code"], "validation_error");
        }
    }

    // Explicit JSON `null` for `approval_mode` on POST /grants -> 422 validation_error.
    let null_create = h
        .try_grant(
            &agent_id,
            &service_id,
            json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": null }]),
        )
        .await;
    assert_eq!(null_create.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(null_create.body["error"]["code"], "validation_error");

    // Valid any / once / once_passkey rules round-trip cleanly.
    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([
                { "capability": "ping", "effect": "ask", "approval_mode": "once" },
                { "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }
            ]),
        )
        .await;
    let grant_id = id_of(&grant);
    let initial_revision = grant["grant_revision"].as_str().unwrap().to_owned();
    let audit_before_null = h
        .get("/audit?limit=200")
        .await
        .expect_status(StatusCode::OK)["events"]
        .as_array()
        .unwrap()
        .len();

    // Explicit JSON `null` on PUT /grants/:id/rules -> 422 validation_error with unchanged
    // Grant revision and unchanged Audit Log count (Astra M1.2).
    let null_put = h
        .put(
            &format!("/grants/{grant_id}/rules"),
            json!({
                "rules": [{ "capability": "ping", "effect": "ask", "approval_mode": null }]
            }),
        )
        .await;
    assert_eq!(null_put.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(null_put.body["error"]["code"], "validation_error");
    let grants_after_null = h.get("/grants").await.expect_status(StatusCode::OK);
    let grant_after_null = grants_after_null["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == grant_id)
        .expect("grant still present");
    assert_eq!(grant_after_null["grant_revision"], initial_revision);
    let audit_after_null = h
        .get("/audit?limit=200")
        .await
        .expect_status(StatusCode::OK)["events"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(audit_after_null, audit_before_null);
    let rules_arr = grant["rules"].as_array().unwrap();
    let mode_of = |cap: &str| {
        rules_arr.iter().find(|r| r["capability"] == cap).unwrap()["approval_mode"]
            .as_str()
            .unwrap()
    };
    assert_eq!(mode_of("ping"), "once");
    assert_eq!(mode_of("delete_record"), "once_passkey");

    // Policy preview: relaxing once_passkey -> once flags loosens = true; tightening once -> once_passkey does not.
    let relaxed = h
        .post(
            &format!("/services/{service_id}/policy-preview"),
            json!({
                "grant_id": grant_id,
                "unknown_tool_action": "deny",
                "rules": [
                    { "capability": "ping", "effect": "ask", "approval_mode": "once" },
                    { "capability": "delete_record", "effect": "ask", "approval_mode": "once" }
                ]
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(relaxed["loosens"], true);

    let tightened = h
        .post(
            &format!("/services/{service_id}/policy-preview"),
            json!({
                "grant_id": grant_id,
                "unknown_tool_action": "deny",
                "rules": [
                    { "capability": "ping", "effect": "ask", "approval_mode": "once_passkey" },
                    { "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }
                ]
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(tightened["loosens"], false);
}

// ---------------------------------------------------------------------------
// 2. `once` mode & stricter-of-(snapshot, current rule) enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn once_mode_refuses_lease_and_promote_and_stricter_of_snapshot_or_current_rule_wins() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let (mcp_base, _) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    let (agent_id, token) = h.agent_with_token("bot").await;
    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": "once" }]),
        )
        .await;
    let grant_id = id_of(&grant);
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;

    // Case A: Request snapshotted as `once`, rule loosened to `any` before deciding ->
    // `approve_lease` and `promote_allow` MUST STILL fail closed with 403!
    let call_a = spawn(h.mcp_request(
        path,
        &token,
        tool_call(10, "delete_record", json!({ "record_id": 1 })),
        Some(&session),
    ));
    let pending_a = h.wait_for_pending("dns").await;
    assert_eq!(pending_a["approval_mode"], "once");
    let id_a = id_of(&pending_a);

    h.put(
        &format!("/grants/{grant_id}/rules"),
        json!({
            "rules": [{ "capability": "delete_record", "effect": "ask", "approval_mode": "any" }]
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    for forbidden_decision in [
        json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 }),
        json!({ "decision": "promote_allow" }),
    ] {
        let refused = h.decide(&id_a, forbidden_decision).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["error"]["code"], "forbidden");
    }

    // `approve_once` still works and completes the held call.
    h.decide(&id_a, json!({ "decision": "approve_once" }))
        .await
        .expect_status(StatusCode::OK);
    let res_a = call_a.await.unwrap();
    assert_eq!(res_a.body["result"]["isError"], false);

    // Case B: Request snapshotted as `any`, rule tightened to `once` before deciding ->
    // current rule's stricter `once` mode wins!
    let call_b = spawn(h.mcp_request(
        path,
        &token,
        tool_call(11, "delete_record", json!({ "record_id": 2 })),
        Some(&session),
    ));
    let pending_b = h.wait_for_pending("dns").await;
    assert_eq!(pending_b["approval_mode"], "any");
    let id_b = id_of(&pending_b);

    h.put(
        &format!("/grants/{grant_id}/rules"),
        json!({
            "rules": [{ "capability": "delete_record", "effect": "ask", "approval_mode": "once" }]
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Pending GET detail and list endpoints compute effective `approval_mode` ("once"), while
    // SQLite preserves the untouched creation snapshot ("any").
    let detail_once = h
        .get(&format!("/approvals/{id_b}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(detail_once["approval"]["approval_mode"], "once");

    for forbidden_decision in [
        json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 }),
        json!({ "decision": "promote_allow" }),
    ] {
        let refused = h.decide(&id_b, forbidden_decision).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["error"]["code"], "forbidden");
    }

    // Tightening further to `once_passkey` while `id_b` is still pending updates `GET /approvals/:id`
    // and `GET /approvals` (`full` and `summary`) to `"once_passkey"` and makes regular `approve_once`
    // fail closed (403), while `deny` without fresh step-up still works!
    h.put(
        &format!("/grants/{grant_id}/rules"),
        json!({
            "rules": [{ "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }]
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    let detail_passkey = h
        .get(&format!("/approvals/{id_b}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(detail_passkey["approval"]["approval_mode"], "once_passkey");
    for list_path in [
        "/approvals?status=pending",
        "/approvals?status=pending&view=summary",
    ] {
        let listed = h.get(list_path).await.expect_status(StatusCode::OK);
        assert_eq!(listed["approvals"][0]["id"], id_b);
        assert_eq!(listed["approvals"][0]["approval_mode"], "once_passkey");
    }
    let raw_snapshot = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(id_b.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(raw_snapshot.approval_mode, ApprovalMode::Any);

    let refused_once = h.decide(&id_b, json!({ "decision": "approve_once" })).await;
    assert_eq!(refused_once.status, StatusCode::FORBIDDEN);

    h.set_step_up_age(10 * 60_000).await;
    h.decide(&id_b, json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::OK);
    let res_b = call_b.await.unwrap();
    assert_eq!(res_b.body["result"]["isError"], true);
}

// ---------------------------------------------------------------------------
// 3. `once_passkey`: quick-action suppression, WebAuthn UV=1 proof, Unlock &
//    Approve, single-use forwarding, at-rest proof clearing, & offline verify
// ---------------------------------------------------------------------------

#[tokio::test]
async fn once_passkey_enforces_fresh_uv_assertion_forwards_proof_once_and_clears_at_rest() {
    let mut h = Harness::start().await;
    let (alice_id, _) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    // Register Alice's ES256 Passkey and Bob's ES256 Passkey (to verify cross-user rejection).
    let mut alice_passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"alice-pk-01");
    let registered_dto = register_passkey(&mut h, "Alice YubiKey", &alice_passkey).await;
    assert_eq!(registered_dto["rp_id"], "localhost");
    assert_eq!(
        registered_dto["credential_id"],
        URL_SAFE_NO_PAD.encode(b"alice-pk-01")
    );
    assert!(
        registered_dto["public_key_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );

    let me = h.get("/auth/me").await.expect_status(StatusCode::OK);
    let exported_pem = me["passkeys"][0]["public_key_pem"]
        .as_str()
        .unwrap()
        .to_owned();
    let exported_cred_id = me["passkeys"][0]["credential_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let exported_rp_id = me["passkeys"][0]["rp_id"].as_str().unwrap().to_owned();

    let (bob_cookie, _, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let alice_cookie = h.cookie.clone();
    h.cookie = bob_cookie;
    let mut bob_passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"bob-pk-01");
    register_passkey(&mut h, "Bob Key", &bob_passkey).await;
    h.cookie = alice_cookie;

    // Create a `ram_locked` Vault so we exercise Unlock & Approve with `once_passkey`,
    // plus an ntfy channel with `allow_quick_actions: true`.
    let vault = h
        .create_vault(json!({
            "slug": "prod",
            "display_name": "Prod",
            "lock_policy": "ram_locked",
        }))
        .await;
    let vault_id = id_of(&vault);

    let (ntfy_url, seen_actions) = ntfy_actions_receiver().await;
    h.post(
        "/notifications/channels",
        json!({
            "kind": "ntfy",
            "display_name": "Ops Phone",
            "config": {
                "server_url": ntfy_url,
                "topic": "ops-alerts",
                "allow_quick_actions": true,
                "allow_loopback": true,
            }
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "treasury",
                "display_name": "Treasury MCP",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);

    let (agent_id, agent_token) = h.agent_with_token("prod-agent").await;
    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([
                { "capability": "ping", "effect": "allow" },
                { "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }
            ]),
        )
        .await;
    let grant_id = id_of(&grant);

    let mcp_path = "/mcp/prod/treasury";
    let mcp_sess = h.mcp_session(mcp_path, &agent_token).await;

    // 1. Trigger a `once_passkey` Approval Request on an unlocked Vault first to verify
    //    ntfy quick-action token suppression (even when Vault is unlocked and preview is complete!).
    let call_1 = spawn(h.mcp_request(
        mcp_path,
        &agent_token,
        tool_call(21, "delete_record", json!({ "zone": "example.com" })),
        Some(&mcp_sess),
    ));
    let pending_1 = h.wait_for_pending("treasury").await;
    let approval_1_id = id_of(&pending_1);
    assert_eq!(pending_1["approval_mode"], "once_passkey");

    let alert_1_actions = nth_actions(&seen_actions, 0).await.unwrap();
    assert!(
        button_token(&alert_1_actions, "Approve Once").is_none(),
        "once_passkey MUST suppress Approve Once quick-action tokens"
    );
    let deny_quick_token = button_token(&alert_1_actions, "Deny")
        .expect("Deny quick action remains available for once_passkey");

    // Even if a forged/minted `approve_once` quick-action token existed in storage,
    // `quick_decide` MUST refuse it with 403 forbidden!
    let (raw_forged, forged_hash) = mast_crypto::generate_action_token();
    let stored_req_1 = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(approval_1_id.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        h.state
            .store
            .create_approval_action_token(&ApprovalActionToken {
                id: ApprovalActionTokenId::new(),
                approval_request_id: stored_req_1.id.clone(),
                user_id: alice_id.clone(),
                action: QuickDecisionAction::ApproveOnce,
                call_hash: stored_req_1.call_hash.clone(),
                token_hash: forged_hash,
                expires_at: stored_req_1.expires_at,
                used_at: None,
                created_at: now_ms(),
            })
            .await
            .unwrap()
    );

    let forged_quick = quick_decide(&h, raw_forged.expose_secret()).await;
    assert_eq!(forged_quick.status, StatusCode::FORBIDDEN);
    assert_eq!(forged_quick.body["error"]["code"], "forbidden");

    // Standard 60s session step-up `decide` (`approve_once`) is ALSO refused with 403 forbidden!
    h.post("/auth/step-up/password", json!({ "password": PASSWORD }))
        .await
        .expect_status(StatusCode::OK);
    let session_decide = h
        .decide(&approval_1_id, json!({ "decision": "approve_once" }))
        .await;
    assert_eq!(session_decide.status, StatusCode::FORBIDDEN);
    assert_eq!(session_decide.body["error"]["code"], "forbidden");

    // `quick_decide` with the real `Deny` token succeeds cleanly.
    quick_decide(&h, &deny_quick_token)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(call_1.await.unwrap().body["result"]["isError"], true);

    // Clear deny cooldown on the Grant so the next call can proceed immediately.
    h.patch(
        &format!("/grants/{grant_id}"),
        json!({ "deny_cooldown_seconds": 0 }),
    )
    .await
    .expect_status(StatusCode::OK);

    // 2. Lock the `ram_locked` Vault, hold a `once_passkey` tool call, test negative WebAuthn
    //    assertions, then Unlock & Approve with a valid `UV=1` Passkey proof!
    h.post(&format!("/vaults/{vault_id}/lock"), json!({}))
        .await
        .expect_status(StatusCode::OK);

    let exact_args = json!({ "record_id": 4242, "zone": "prod.example.com" });
    let call_2 = spawn(h.mcp_request(
        mcp_path,
        &agent_token,
        tool_call(22, "delete_record", exact_args.clone()),
        Some(&mcp_sess),
    ));
    let pending_2 = h.wait_for_pending("treasury").await;
    let approval_2_id = id_of(&pending_2);
    assert_eq!(pending_2["vault_locked"], true);
    assert_eq!(pending_2["approval_mode"], "once_passkey");

    // Age session step-up past the 5-minute management step-up window (and 60s JIT window) to
    // prove `passkey-approve` relies on its own fresh per-request WebAuthn assertion and never
    // grants general session step-up.
    h.set_step_up_age(10 * 60_000).await;

    let start_path = format!("/approvals/{approval_2_id}/passkey-approve/start");
    let finish_path = format!("/approvals/{approval_2_id}/passkey-approve/finish");

    // Negative check A: UV=0 (`user_verified = false`) -> 401 unauthorized.
    let s_uv0 = h
        .post(&start_path, json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(s_uv0["publicKey"]["userVerification"], "required");
    assert_eq!(s_uv0["proof_challenge"]["aud"], mcp_base);
    let ch_uv0 = s_uv0["challenge_id"].as_str().unwrap();
    let wa_uv0 = s_uv0["publicKey"]["challenge"].as_str().unwrap();
    let bad_uv = h
        .post(
            &finish_path,
            json!({
                "challenge_id": ch_uv0,
                "credential": alice_passkey.assert_with_options(wa_uv0, false, None, false),
                "vault_master_password": PASSWORD,
            }),
        )
        .await;
    assert_eq!(bad_uv.status, StatusCode::UNAUTHORIZED);

    // Replaying consumed challenge_id fails closed with 401.
    let replay_ch = h
        .post(
            &finish_path,
            json!({
                "challenge_id": ch_uv0,
                "credential": alice_passkey.assert_with_options(wa_uv0, true, None, false),
                "vault_master_password": PASSWORD,
            }),
        )
        .await;
    assert_eq!(replay_ch.status, StatusCode::UNAUTHORIZED);

    // Negative check B: Wrong origin, corrupted signature, and another User's Passkey -> 401.
    for case in ["wrong_origin", "corrupt_sig", "wrong_user_passkey"] {
        let s = h
            .post(&start_path, json!({}))
            .await
            .expect_status(StatusCode::OK);
        let ch = s["challenge_id"].as_str().unwrap();
        let wa = s["publicKey"]["challenge"].as_str().unwrap();
        let cred = match case {
            "wrong_origin" => {
                alice_passkey.assert_with_options(wa, true, Some("https://evil.example.com"), false)
            }
            "corrupt_sig" => alice_passkey.assert_with_options(wa, true, None, true),
            "wrong_user_passkey" => bob_passkey.assert_with_options(wa, true, None, false),
            _ => unreachable!(),
        };
        let r = h
            .post(
                &finish_path,
                json!({
                    "challenge_id": ch,
                    "credential": cred,
                    "vault_master_password": PASSWORD,
                }),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{case}");
    }

    // Positive flow: UV=1 assertion + Unlock & Approve password succeeds, and proof expiry is
    // strictly bounded to PASSKEY_PROOF_WINDOW_MS (60_000 ms), WITHOUT refreshing session step-up!
    let before_start = now_ms();
    let s_ok = h
        .post(&start_path, json!({}))
        .await
        .expect_status(StatusCode::OK);
    let after_start = now_ms();
    let proof_exp = s_ok["proof_challenge"]["expires_at"].as_i64().unwrap();
    assert!(
        proof_exp >= before_start + PASSKEY_PROOF_WINDOW_MS
            && proof_exp <= after_start + PASSKEY_PROOF_WINDOW_MS,
        "proof_challenge.expires_at must use 60_000 ms window"
    );
    let ch_ok = s_ok["challenge_id"].as_str().unwrap();
    let wa_ok = s_ok["publicKey"]["challenge"].as_str().unwrap();
    let finish_ok = h
        .post(
            &finish_path,
            json!({
                "challenge_id": ch_ok,
                "credential": alice_passkey.assert_with_options(wa_ok, true, None, false),
                "vault_master_password": PASSWORD,
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(finish_ok["approval"]["status"], "approved");
    assert_eq!(finish_ok["approval"]["decision_scope"], "once");
    assert_eq!(finish_ok["vault_unlocked"], true);

    // Completing `/passkey-approve/finish` MUST NOT refresh session step-up (`least privilege`):
    // a step-up-gated Grant mutation on the stale session still returns `403 step_up_required`.
    let step_up_check = h
        .put(
            &format!("/grants/{grant_id}/rules"),
            json!({
                "rules": [
                    { "capability": "ping", "effect": "allow" },
                    { "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }
                ]
            }),
        )
        .await;
    assert_eq!(step_up_check.status, StatusCode::FORBIDDEN);
    assert_eq!(step_up_check.body["error"]["code"], "step_up_required");

    let mcp_reply = call_2.await.unwrap();
    assert_eq!(mcp_reply.status, StatusCode::OK);
    assert_eq!(mcp_reply.body["result"]["isError"], false);

    // Proof MUST be cleared at rest immediately upon single-use consumption!
    let after_consume = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(approval_2_id.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_consume.status, ApprovalStatus::Consumed);
    assert!(
        after_consume.approval_proof_enc.is_none(),
        "approval_proof_enc must be cleared immediately after single-use consumption"
    );

    // Subsequent allowed tool calls do NOT carry X-MAST-Approval-Proof.
    let ping_reply = h
        .mcp(
            mcp_path,
            &agent_token,
            tool_call(23, "ping", json!({})),
            Some(&mcp_sess),
        )
        .await;
    assert_eq!(ping_reply.status, StatusCode::OK);

    // Inspect upstream recorded calls: ONLY the single `delete_record` tools/call received
    // `X-MAST-Approval-Proof`; `initialize`, `notifications/initialized`, and `ping` received None!
    let observed = upstream_calls.lock().unwrap().clone();
    let with_proof: Vec<_> = observed
        .iter()
        .filter(|c| c.proof_header.is_some())
        .collect();
    assert_eq!(
        with_proof.len(),
        1,
        "exactly one upstream call may receive X-MAST-Approval-Proof"
    );
    assert_eq!(with_proof[0].method, "tools/call");
    assert_eq!(with_proof[0].tool_name.as_deref(), Some("delete_record"));
    let live_proof_header = with_proof[0].proof_header.as_ref().unwrap();

    // Independent offline SPKI PEM verification using ONLY `/api/v1/auth/me` exports!
    let mut verifier = OfflineProofVerifier::new(&mcp_base, &exported_rp_id, &[&localhost_origin]);
    verifier.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier.verify(
            live_proof_header,
            &agent_id,
            &service_id,
            "delete_record",
            &exact_args,
            now_ms(),
        ),
        Ok(())
    );
    // Replaying the exact same proof header a second time is rejected offline!
    assert_eq!(
        verifier.verify(
            live_proof_header,
            &agent_id,
            &service_id,
            "delete_record",
            &exact_args,
            now_ms(),
        ),
        Err("replayed approval_id")
    );

    // Verify audit trail records `via: "passkey_proof"` and valid SHA-512 chain.
    let audit = h
        .get("/audit?limit=100")
        .await
        .expect_status(StatusCode::OK);
    let passkey_decided = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| {
            e["event_type"] == "approval.decided"
                && e["sanitized_meta"]["approval_id"] == approval_2_id
        })
        .expect("approval.decided event for approval_2");
    assert_eq!(passkey_decided["sanitized_meta"]["via"], "passkey_proof");
    assert_eq!(passkey_decided["sanitized_meta"]["decision_scope"], "once");
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 4. Downstream `X-MAST-Approval-Proof` stripping across MCP and HTTP proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn downstream_agent_x_mast_approval_proof_is_stripped_on_mcp_and_http_proxy() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let (mcp_base, mcp_calls) = mock_mcp_upstream().await;
    let (http_base, http_proofs) = mock_http_upstream().await;

    let mcp_svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "mcp-clean",
                "display_name": "MCP Clean",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let http_svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "http-clean",
                "display_name": "HTTP Clean",
                "service_kind": "http_upstream",
                "upstream_url": http_base,
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;

    // Configuring `X-MAST-Approval-Proof` as an injected static_header is also forbidden.
    let bad_static = h
        .post(
            &format!("/vaults/{vault_id}/services"),
            json!({
                "slug": "bad-header",
                "display_name": "Bad Header",
                "service_kind": "http_upstream",
                "upstream_url": http_base,
                "auth_mode": "static_header",
                "static_secret": {
                    "header_name": "X-MAST-Approval-Proof",
                    "value": "forged-static-secret-value"
                },
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    assert_eq!(bad_static.status, StatusCode::UNPROCESSABLE_ENTITY);

    let (agent_id, token) = h.agent_with_token("forger").await;
    h.grant(
        &agent_id,
        &id_of(&mcp_svc),
        json!([{ "capability": "ping", "effect": "allow" }]),
    )
    .await;
    h.grant(
        &agent_id,
        &id_of(&http_svc),
        json!([{ "capability": "GET /**", "effect": "allow" }]),
    )
    .await;

    let mcp_path = "/mcp/personal/mcp-clean";
    let sess = h.mcp_session(mcp_path, &token).await;

    // Agent sends forged X-MAST-Approval-Proof to MCP gateway.
    let forged_mcp = h
        .mcp_request(
            mcp_path,
            &token,
            tool_call(31, "ping", json!({})),
            Some(&sess),
        )
        .header("X-MAST-Approval-Proof", "forged-downstream-mcp-proof");
    let mcp_res = Reply::read(respond(forged_mcp).await).await;
    assert_eq!(mcp_res.status, StatusCode::OK);
    for call in mcp_calls.lock().unwrap().iter() {
        assert!(
            call.proof_header.is_none(),
            "downstream X-MAST-Approval-Proof leaked to MCP upstream"
        );
    }

    // Agent sends forged X-MAST-Approval-Proof to HTTP reverse proxy.
    let forged_http = h
        .agent_request(Method::GET, "/proxy/personal/http-clean/v1/items", &token)
        .header("X-MAST-Approval-Proof", "forged-downstream-http-proof");
    let http_res = Reply::read(respond(forged_http).await).await;
    assert_eq!(http_res.status, StatusCode::OK);
    let recorded_http = http_proofs.lock().unwrap().clone();
    assert_eq!(recorded_http, vec![None]);
}

// ---------------------------------------------------------------------------
// 5. Documented Test Vectors & Offline Verifier Negative Cases
// ---------------------------------------------------------------------------

const VECTOR_1_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI5mHlPTAf7Qbetm2JwLrUDctXhso\n\
H4hzdJ9qD+6noDLZ+wrTXMlJYiSRkpTXSYt4o/9tRqvDoxFrwp564VjgMw==\n\
-----END PUBLIC KEY-----";
const VECTOR_1_CRED_ID: &str = "bWFzdC1kb2MtdmVjdG9yLWNyZWQtMDE";
const VECTOR_1_CALL_HASH: &str = "a6b37ea4e055d8a75b249f06faee05749b60d1a39353f001a2576b8c31908a703cbe286b9f084e96e5d8828ef4b11b26e2cb2faa0299c87e158fe1e1b73cd8d6";
const VECTOR_1_CANONICAL_CHALLENGE: &str = r#"{"approval_id":"01J8Z4K7R0APPRV00000000001","aud":"https://dns-mcp.example.com","call_hash":"a6b37ea4e055d8a75b249f06faee05749b60d1a39353f001a2576b8c31908a703cbe286b9f084e96e5d8828ef4b11b26e2cb2faa0299c87e158fe1e1b73cd8d6","capability":"delete_dns_record","domain":"mast.approval-proof.v1","expires_at":1767225660000,"v":1}"#;
const VECTOR_1_WEBAUTHN_CHALLENGE: &str = "GPbogvaSSOYDLG4M5SJOYmJTVfuuLXK4f9Jn9SxVa_g";
const VECTOR_1_PROOF_HEADER: &str = concat!(
    "eyJhcHByb3ZhbF9pZCI6IjAxSjhaNEs3UjBBUFBSVjAwMDAwMDAwMDAxIiwiYXVkIjoiaHR0cHM6",
    "Ly9kbnMtbWNwLmV4YW1wbGUuY29tIiwiYXV0aGVudGljYXRvcl9kYXRhIjoiUHBlWHRwLU55STJz",
    "V3hFTmhEOGF3QS1KM3NKYlBEVlczeVZlVWEzMVh1Y0ZBQUFBQnciLCJjYWxsX2hhc2giOiJhNmIz",
    "N2VhNGUwNTVkOGE3NWIyNDlmMDZmYWVlMDU3NDliNjBkMWEzOTM1M2YwMDFhMjU3NmI4YzMxOTA4",
    "YTcwM2NiZTI4NmI5ZjA4NGU5NmU1ZDg4MjhlZjRiMTFiMjZlMmNiMmZhYTAyOTljODdlMTU4ZmUx",
    "ZTFiNzNjZDhkNiIsImNhcGFiaWxpdHkiOiJkZWxldGVfZG5zX3JlY29yZCIsImNsaWVudF9kYXRh",
    "X2pzb24iOiJleUowZVhCbElqb2lkMlZpWVhWMGFHNHVaMlYwSWl3aVkyaGhiR3hsYm1kbElqb2lS",
    "MUJpYjJkMllWTlRUMWxFVEVjMFRUVlRTazlaYlVwVVZtWjFkVXhZU3pSbU9VcHVPVk40Vm1GZlp5",
    "SXNJbTl5YVdkcGJpSTZJbWgwZEhCek9pOHZiV0Z6ZEM1bGVHRnRjR3hsTG1OdmJTSXNJbU55YjNO",
    "elQzSnBaMmx1SWpwbVlXeHpaWDAiLCJjcmVkZW50aWFsX2lkIjoiYldGemRDMWtiMk10ZG1WamRH",
    "OXlMV055WldRdE1ERSIsImRvbWFpbiI6Im1hc3QuYXBwcm92YWwtcHJvb2YudjEiLCJleHBpcmVz",
    "X2F0IjoxNzY3MjI1NjYwMDAwLCJzaWduYXR1cmUiOiJNRVVDSVFESTVCZXAwYlpHUzdfbnhicU9r",
    "cUVlazlLTW9fT01Ub25vNjNfak1fV1QzZ0lnQVkwOTd6MmRhTTBWRHloOElyOFh1UWR2bmptZlk5",
    "aHZ4VktHUENYRHdBcyIsInYiOjF9",
);

const VECTOR_2_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9sVUHAQfGpFZ0wUR3La6wy/P+fIY\n\
e55v2KF5+jpzD8ZEk1uV0APaS/zoA+oNgx4qteFm2TZqIgQDBosoeU5KGQ==\n\
-----END PUBLIC KEY-----";
const VECTOR_2_CRED_ID: &str = "bWFzdC1kb2MtdmVjdG9yLWNyZWQtMDI";
const VECTOR_2_CALL_HASH: &str = "f91c55b14f9bbaa4b70496e11aa17e28b969d41d644d6a055c834f465c3e278db5bc489dd3692a73e7da336dcb71b0ba254a0f6904c3cccbec72eee517335aa3";
const VECTOR_2_CANONICAL_CHALLENGE: &str = r#"{"approval_id":"01J8Z4K7R0APPRV00000000002","aud":"https://treasury.example.com:8444","call_hash":"f91c55b14f9bbaa4b70496e11aa17e28b969d41d644d6a055c834f465c3e278db5bc489dd3692a73e7da336dcb71b0ba254a0f6904c3cccbec72eee517335aa3","capability":"wire_transfer","domain":"mast.approval-proof.v1","expires_at":1767225720000,"v":1}"#;
const VECTOR_2_WEBAUTHN_CHALLENGE: &str = "iUHMps8o4oAt7oUs4G0u7QEBSNkLuOO1_eV_Gwz6Z68";
const VECTOR_2_PROOF_HEADER: &str = concat!(
    "eyJhcHByb3ZhbF9pZCI6IjAxSjhaNEs3UjBBUFBSVjAwMDAwMDAwMDAyIiwiYXVkIjoiaHR0cHM6",
    "Ly90cmVhc3VyeS5leGFtcGxlLmNvbTo4NDQ0IiwiYXV0aGVudGljYXRvcl9kYXRhIjoiU1pZTjVZ",
    "Z09qR2gwTkJjUFpIWmdXNF9rcnJtaWhqTEhtVnp6dW9NZGwyTUZBQUFBQVEiLCJjYWxsX2hhc2gi",
    "OiJmOTFjNTViMTRmOWJiYWE0YjcwNDk2ZTExYWExN2UyOGI5NjlkNDFkNjQ0ZDZhMDU1YzgzNGY0",
    "NjVjM2UyNzhkYjViYzQ4OWRkMzY5MmE3M2U3ZGEzMzZkY2I3MWIwYmEyNTRhMGY2OTA0YzNjY2Ni",
    "ZWM3MmVlZTUxNzMzNWFhMyIsImNhcGFiaWxpdHkiOiJ3aXJlX3RyYW5zZmVyIiwiY2xpZW50X2Rh",
    "dGFfanNvbiI6ImV5SjBlWEJsSWpvaWQyVmlZWFYwYUc0dVoyVjBJaXdpWTJoaGJHeGxibWRsSWpv",
    "aWFWVklUWEJ6T0c4MGIwRjBOMjlWY3pSSE1IVTNVVVZDVTA1clRIVlBUekZmWlZaZlIzZDZObG8y",
    "T0NJc0ltOXlhV2RwYmlJNkltaDBkSEE2THk5c2IyTmhiR2h2YzNRNk9EUTBNeUlzSW1OeWIzTnpU",
    "M0pwWjJsdUlqcG1ZV3h6WlgwIiwiY3JlZGVudGlhbF9pZCI6ImJXRnpkQzFrYjJNdGRtVmpkRzl5",
    "TFdOeVpXUXRNREkiLCJkb21haW4iOiJtYXN0LmFwcHJvdmFsLXByb29mLnYxIiwiZXhwaXJlc19h",
    "dCI6MTc2NzIyNTcyMDAwMCwic2lnbmF0dXJlIjoiTUVVQ0lERE9qd2J2M2d5akp3NGJFQWhtSml2",
    "d29EMldFbnk5UE1XVTFQdmJ4Y1RlQWlFQWdGVWpwU2lQbTNTQ2VsNEhuM0RCX2MtNU5VOEZPdDBR",
    "TG9XdUM2VVFfb2ciLCJ2IjoxfQ",
);

#[test]
fn documented_test_vectors_match_mast_primitives_and_offline_verifier_rejects_tampering() {
    // --- Vector 1: delete_dns_record ---
    let v1_args: Value =
        serde_json::from_str(r#"{"zone":"example.com","record_id":42,"dry_run":false}"#).unwrap();
    let v1_hash = compute_call_hash(
        "01J8Z4K7R0AGENT00000000001",
        "01J8Z4K7R0SERVC00000000001",
        "delete_dns_record",
        &v1_args,
    );
    assert_eq!(hex::encode(&v1_hash), VECTOR_1_CALL_HASH);
    let v1_ch = ApprovalProofChallenge::new(
        "https://dns-mcp.example.com",
        &ApprovalRequestId::from("01J8Z4K7R0APPRV00000000001"),
        1_767_225_660_000,
        "delete_dns_record",
        &v1_hash,
    );
    assert_eq!(v1_ch.canonical_json(), VECTOR_1_CANONICAL_CHALLENGE);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(v1_ch.challenge_sha256()),
        VECTOR_1_WEBAUTHN_CHALLENGE
    );

    let mut verifier_1 = OfflineProofVerifier::new(
        "https://dns-mcp.example.com",
        "mast.example.com",
        &["https://mast.example.com"],
    );
    verifier_1.add_spki_pem_key(VECTOR_1_CRED_ID, VECTOR_1_PEM);
    assert_eq!(
        verifier_1.verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &v1_args,
            1_767_225_600_000,
        ),
        Ok(())
    );
    // Replay of the exact same approval_id is rejected.
    assert_eq!(
        verifier_1.verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &v1_args,
            1_767_225_600_000,
        ),
        Err("replayed approval_id")
    );

    // --- Vector 2: wire_transfer (nested array/object + negative zero `-0.0` + non-default port aud) ---
    let v2_args: Value = serde_json::from_str(
        r#"{"currency":"USD","amount_cents":250000,"memo":"Q1 invoice #104","recipients":[{"share":-0.0,"account":"acct_99"}]}"#,
    )
    .unwrap();
    let v2_hash = compute_call_hash(
        "01J8Z4K7R0AGENT00000000002",
        "01J8Z4K7R0SERVC00000000002",
        "wire_transfer",
        &v2_args,
    );
    assert_eq!(hex::encode(&v2_hash), VECTOR_2_CALL_HASH);
    let v2_ch = ApprovalProofChallenge::new(
        "https://treasury.example.com:8444",
        &ApprovalRequestId::from("01J8Z4K7R0APPRV00000000002"),
        1_767_225_720_000,
        "wire_transfer",
        &v2_hash,
    );
    assert_eq!(v2_ch.canonical_json(), VECTOR_2_CANONICAL_CHALLENGE);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(v2_ch.challenge_sha256()),
        VECTOR_2_WEBAUTHN_CHALLENGE
    );

    let mut verifier_2 = OfflineProofVerifier::new(
        "https://treasury.example.com:8444",
        "localhost",
        &["http://localhost:8443"],
    );
    verifier_2.add_spki_pem_key(VECTOR_2_CRED_ID, VECTOR_2_PEM);
    assert_eq!(
        verifier_2.verify(
            VECTOR_2_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000002",
            "01J8Z4K7R0SERVC00000000002",
            "wire_transfer",
            &v2_args,
            1_767_225_660_000,
        ),
        Ok(())
    );

    // --- Offline negative checks (fresh verifier instance per check) ---
    let fresh_v1 = || {
        let mut v = OfflineProofVerifier::new(
            "https://dns-mcp.example.com",
            "mast.example.com",
            &["https://mast.example.com"],
        );
        v.add_spki_pem_key(VECTOR_1_CRED_ID, VECTOR_1_PEM);
        v
    };

    // (a) Expired proof (`now_ms == expires_at`).
    assert_eq!(
        fresh_v1().verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &v1_args,
            1_767_225_660_000,
        ),
        Err("proof expired")
    );

    // (b) Cross-service / wrong `aud` verifier rejects forwarded proof.
    let mut wrong_aud_verifier = OfflineProofVerifier::new(
        "https://other-mcp.example.com",
        "mast.example.com",
        &["https://mast.example.com"],
    );
    wrong_aud_verifier.add_spki_pem_key(VECTOR_1_CRED_ID, VECTOR_1_PEM);
    assert_eq!(
        wrong_aud_verifier.verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &v1_args,
            1_767_225_600_000,
        ),
        Err("aud mismatch")
    );

    // (c) Altered tool arguments (`record_id: 99` instead of `42`) -> `call_hash mismatch`.
    assert_eq!(
        fresh_v1().verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &json!({"zone": "example.com", "record_id": 99, "dry_run": false}),
            1_767_225_600_000,
        ),
        Err("call_hash mismatch")
    );

    // (d) Altered capability -> `capability mismatch`.
    assert_eq!(
        fresh_v1().verify(
            VECTOR_1_PROOF_HEADER,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "drop_all_zones",
            &v1_args,
            1_767_225_600_000,
        ),
        Err("capability mismatch")
    );

    // (e) Tampered signature byte -> `signature verification failed`.
    let mut env_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(VECTOR_1_PROOF_HEADER).unwrap()).unwrap();
    let mut sig_raw = URL_SAFE_NO_PAD
        .decode(env_json["signature"].as_str().unwrap())
        .unwrap();
    let last = sig_raw.len() - 1;
    sig_raw[last] ^= 0x01;
    env_json["signature"] = json!(URL_SAFE_NO_PAD.encode(&sig_raw));
    let tampered_header = URL_SAFE_NO_PAD.encode(env_json.to_string().as_bytes());
    assert_eq!(
        fresh_v1().verify(
            &tampered_header,
            "01J8Z4K7R0AGENT00000000001",
            "01J8Z4K7R0SERVC00000000001",
            "delete_dns_record",
            &v1_args,
            1_767_225_600_000,
        ),
        Err("signature verification failed")
    );
}

// ---------------------------------------------------------------------------
// 6. Bundle lazy handshake isolation & retry-after-hold consumption
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bundle_lazy_handshake_and_retry_flow_attach_passkey_proof_only_to_tool_call() {
    let mut h = Harness::start_with(|cfg| {
        // Short inline hold so the first call times out into ticket mode (`pending_approval`),
        // exercising Passkey proof persistence across the retry flow!
        cfg.jit_hold = Duration::from_millis(120);
    })
    .await;
    let (_, vault_id) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    let mut passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"bundle-pk-01");
    register_passkey(&mut h, "Bundle Key", &passkey).await;

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);

    let bundle = h
        .post(
            "/bundles",
            json!({
                "slug": "ops",
                "display_name": "Ops Bundle",
                "services": [{ "service_id": service_id, "tool_prefix": "dns" }]
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let bundle_path = bundle["bundle"]["mcp_endpoint_path"]
        .as_str()
        .unwrap()
        .to_owned();

    let (agent_id, token) = h.agent_with_token("bundle-bot").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }]),
    )
    .await;

    h.mcp(&bundle_path, &token, common::agents::initialize(), None)
        .await
        .expect_status(StatusCode::OK);
    let args = json!({ "record_id": 777, "zone": "bundle.example.com" });

    // First call times out after 120ms inline hold, leaving a pending `once_passkey` ticket.
    let first = h
        .mcp(
            &bundle_path,
            &token,
            tool_call(41, "dns__delete_record", args.clone()),
            None,
        )
        .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["result"]["isError"], true);

    let pending = h.wait_for_pending("dns").await;
    let approval_id = id_of(&pending);
    assert_eq!(pending["approval_mode"], "once_passkey");

    // Approve via Passkey proof while no Agent request is actively held in memory.
    let start = h
        .post(
            &format!("/approvals/{approval_id}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    let ch_id = start["challenge_id"].as_str().unwrap();
    let wa_ch = start["publicKey"]["challenge"].as_str().unwrap();
    h.post(
        &format!("/approvals/{approval_id}/passkey-approve/finish"),
        json!({
            "challenge_id": ch_id,
            "credential": passkey.assert_with_options(wa_ch, true, None, false),
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Retry through the Bundle endpoint: lazy upstream `initialize` + `notifications/initialized`
    // MUST NOT carry `X-MAST-Approval-Proof`, while `tools/call` MUST carry it once!
    let retry = h
        .mcp(
            &bundle_path,
            &token,
            tool_call(42, "dns__delete_record", args.clone()),
            None,
        )
        .await;
    assert_eq!(retry.status, StatusCode::OK);
    assert_eq!(retry.body["result"]["isError"], false);

    let calls = upstream_calls.lock().unwrap().clone();
    let init_calls: Vec<_> = calls
        .iter()
        .filter(|c| c.method == "initialize" || c.method == "notifications/initialized")
        .collect();
    assert!(!init_calls.is_empty(), "bundle lazy handshake must run");
    for c in &init_calls {
        assert!(
            c.proof_header.is_none(),
            "Bundle handshake leaked X-MAST-Approval-Proof on {}",
            c.method
        );
    }
    let tool_calls: Vec<_> = calls.iter().filter(|c| c.method == "tools/call").collect();
    assert_eq!(tool_calls.len(), 1);
    assert!(tool_calls[0].proof_header.is_some());

    // Stored proof is immediately cleared to NULL after retry consumption.
    let consumed = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(approval_id.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consumed.status, ApprovalStatus::Consumed);
    assert!(consumed.approval_proof_enc.is_none());
}

// ---------------------------------------------------------------------------
// 7. Mixed-constraint Grant (`any` priority 100 + `zone=prod` `once_passkey`
//    priority 10) blocks Lease & Promote bypass end-to-end (Opus B1, Astra M1.1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mixed_constraint_grant_blocks_lease_and_promote_and_requires_passkey_for_prod() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    let mut passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"mixed-pk-01");
    let pk_dto = register_passkey(&mut h, "Mixed Key", &passkey).await;
    let exported_pem = pk_dto["public_key_pem"].as_str().unwrap().to_owned();
    let exported_cred_id = pk_dto["credential_id"].as_str().unwrap().to_owned();

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    let (agent_id, token) = h.agent_with_token("mixed-bot").await;

    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([
                {
                    "capability": "delete_record",
                    "effect": "ask",
                    "approval_mode": "any",
                    "priority": 100
                },
                {
                    "capability": "delete_record",
                    "effect": "ask",
                    "approval_mode": "once_passkey",
                    "constraints": { "arg_equals": { "zone": "prod" } },
                    "priority": 10
                }
            ]),
        )
        .await;
    let grant_id = id_of(&grant);

    let path = "/mcp/personal/dns";
    let sess = h.mcp_session(path, &token).await;

    // 1. Unconstrained staging call (`zone = "staging"`) matches the `any` rule, yet `approve_lease`
    //    and `promote_allow` MUST be refused (403) because a constrained `once_passkey` rule
    //    covers `delete_record`, and pending DTO reports effective `approval_mode: "once"`.
    let staging_call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(51, "delete_record", json!({ "zone": "staging" })),
        Some(&sess),
    ));
    let pending_staging = h.wait_for_pending("dns").await;
    let staging_id = id_of(&pending_staging);
    assert_eq!(pending_staging["approval_mode"], "once");

    // Both `GET /approvals/:id` and `GET /approvals?view=summary` MUST report `"once"` for
    // `zone = "staging"` while `view=summary` still omits raw arguments over the wire (Astra M1).
    let staging_detail = h
        .get(&format!("/approvals/{staging_id}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(staging_detail["approval"]["approval_mode"], "once");
    let staging_summary = h
        .get("/approvals?status=pending&view=summary")
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(staging_summary["approvals"][0]["id"], staging_id);
    assert_eq!(staging_summary["approvals"][0]["approval_mode"], "once");
    assert_eq!(staging_summary["approvals"][0]["call_args"], Value::Null);
    assert_eq!(
        staging_summary["approvals"][0]["call_args_canonical_json"],
        Value::Null
    );
    assert_eq!(staging_summary["approvals"][0]["full_args_available"], true);

    for forbidden in [
        json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 }),
        json!({ "decision": "promote_allow" }),
    ] {
        let r = h.decide(&staging_id, forbidden).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.body["error"]["code"], "forbidden");
    }

    // Exact single-call `approve_once` still works for staging without a Passkey proof.
    h.decide(&staging_id, json!({ "decision": "approve_once" }))
        .await
        .expect_status(StatusCode::OK);
    let staging_res = staging_call.await.unwrap();
    assert_eq!(staging_res.body["result"]["isError"], false);

    // 2. Defense-in-depth: even if a capability-wide timed Lease (`call_hash: None`) existed in
    //    storage on `delete_record`, `zone = "prod"` MUST ignore it and hold for `once_passkey`!
    h.state
        .store
        .create_lease(
            &EphemeralLease {
                id: LeaseId::new(),
                approval_request_id: ApprovalRequestId::from(staging_id.as_str()),
                grant_id: GrantId::from(grant_id.as_str()),
                capability: "delete_record".into(),
                call_hash: None,
                remaining_uses: None,
                expires_at: now_ms() + 600_000,
                revoked_at: None,
                created_at: now_ms(),
            },
            Some(&format!("{mcp_base}/mcp")),
        )
        .await
        .unwrap();

    let prod_args = json!({ "zone": "prod", "\u{E000}": "bmp-pua", "\u{1F600}": "supplementary" });
    let prod_call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(52, "delete_record", prod_args.clone()),
        Some(&sess),
    ));
    let pending_prod = h.wait_for_pending("dns").await;
    let prod_id = id_of(&pending_prod);
    assert_eq!(pending_prod["approval_mode"], "once_passkey");

    let prod_detail = h
        .get(&format!("/approvals/{prod_id}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(prod_detail["approval"]["approval_mode"], "once_passkey");
    let prod_summary = h
        .get("/approvals?status=pending&view=summary")
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(prod_summary["approvals"][0]["id"], prod_id);
    assert_eq!(
        prod_summary["approvals"][0]["approval_mode"],
        "once_passkey"
    );
    assert_eq!(prod_summary["approvals"][0]["call_args"], Value::Null);
    assert_eq!(
        prod_summary["approvals"][0]["call_args_canonical_json"],
        Value::Null
    );

    for forbidden in [
        json!({ "decision": "approve_once" }),
        json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 }),
        json!({ "decision": "promote_allow" }),
    ] {
        let r = h.decide(&prod_id, forbidden).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }

    // Approve `zone = "prod"` via fresh WebAuthn Passkey proof.
    let start = h
        .post(
            &format!("/approvals/{prod_id}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    let ch = start["challenge_id"].as_str().unwrap();
    let wa = start["publicKey"]["challenge"].as_str().unwrap();
    h.post(
        &format!("/approvals/{prod_id}/passkey-approve/finish"),
        json!({
            "challenge_id": ch,
            "credential": passkey.assert_with_options(wa, true, None, false),
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    let prod_res = prod_call.await.unwrap();
    assert_eq!(prod_res.body["result"]["isError"], false);

    let observed = upstream_calls.lock().unwrap().clone();
    let tool_calls: Vec<_> = observed
        .iter()
        .filter(|c| c.method == "tools/call")
        .collect();
    assert_eq!(tool_calls.len(), 2);
    assert!(tool_calls[0].proof_header.is_none());
    let prod_proof = tool_calls[1]
        .proof_header
        .as_ref()
        .expect("zone=prod must carry X-MAST-Approval-Proof");

    // Item 7: Verify mixed Unicode key ordering (`U+1F600` [0xD83D, 0xDE00] < `U+E000` [0xE000]
    // in RFC 8785 UTF-16 code-unit order, opposite of UTF-8 byte order 0xEE < 0xF0) using
    // hand-constructed canonical bytes!
    let utf16_sorted_bytes =
        "{\"zone\":\"prod\",\"\u{1F600}\":\"supplementary\",\"\u{E000}\":\"bmp-pua\"}";
    let utf8_sorted_bytes =
        "{\"zone\":\"prod\",\"\u{E000}\":\"bmp-pua\",\"\u{1F600}\":\"supplementary\"}";

    let mut verifier_utf8 = OfflineProofVerifier::new(&mcp_base, "localhost", &[&localhost_origin]);
    verifier_utf8.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier_utf8.verify_canonical_bytes(
            prod_proof,
            &agent_id,
            &service_id,
            "delete_record",
            utf8_sorted_bytes.as_bytes(),
            now_ms(),
        ),
        Err("call_hash mismatch"),
        "UTF-8 byte-sorted keys must fail RFC 8785 UTF-16 canonicalization check"
    );

    let mut verifier_utf16 =
        OfflineProofVerifier::new(&mcp_base, "localhost", &[&localhost_origin]);
    verifier_utf16.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier_utf16.verify_canonical_bytes(
            prod_proof,
            &agent_id,
            &service_id,
            "delete_record",
            utf16_sorted_bytes.as_bytes(),
            now_ms(),
        ),
        Ok(())
    );
}

// ---------------------------------------------------------------------------
// 8. Disabling Service between `/passkey-approve/start` and `/finish` fails
//    closed in-transaction with zero Lease created (Astra S1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disabling_service_between_passkey_approve_start_and_finish_fails_closed() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    let mut passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"race-pk-01");
    register_passkey(&mut h, "Race Key", &passkey).await;

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    let (agent_id, token) = h.agent_with_token("race-bot").await;
    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }]),
        )
        .await;
    let grant_id = id_of(&grant);

    let path = "/mcp/personal/dns";
    let sess = h.mcp_session(path, &token).await;
    let held = spawn(h.mcp_request(
        path,
        &token,
        tool_call(61, "delete_record", json!({ "record_id": 88 })),
        Some(&sess),
    ));
    let pending = h.wait_for_pending("dns").await;
    let approval_id = id_of(&pending);

    let start = h
        .post(
            &format!("/approvals/{approval_id}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    let ch_id = start["challenge_id"].as_str().unwrap();
    let wa_ch = start["publicKey"]["challenge"].as_str().unwrap();

    // Disable the Service while the Passkey prompt is open.
    h.patch(
        &format!("/services/{service_id}"),
        json!({ "enabled": false }),
    )
    .await
    .expect_status(StatusCode::OK);

    let finish = h
        .post(
            &format!("/approvals/{approval_id}/passkey-approve/finish"),
            json!({
                "challenge_id": ch_id,
                "credential": passkey.assert_with_options(wa_ch, true, None, false),
            }),
        )
        .await;
    assert_eq!(finish.status, StatusCode::FORBIDDEN);

    let leases = h
        .state
        .store
        .list_active_leases(&GrantId::from(grant_id.as_str()), "delete_record", now_ms())
        .await
        .unwrap();
    assert!(
        leases.is_empty(),
        "no Lease may be created when Service is disabled"
    );

    // Denying still succeeds even while the Service is disabled, releasing the held request cleanly.
    h.decide(&approval_id, json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::OK);
    let res = held.await.unwrap();
    assert_eq!(res.body["result"]["isError"], true);
    let tool_calls = upstream_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.method == "tools/call")
        .count();
    assert_eq!(tool_calls, 0);
}

// ---------------------------------------------------------------------------
// 9. Late Passkey approval right before request expiry survives expiry sweep
//    with `X-MAST-Approval-Proof` (60s window) and never executes headerless
//    (Astra M2.1, Fable B1a)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn late_passkey_approval_survives_request_expiry_sweep_and_never_executes_headerless() {
    let mut h = Harness::start_with(|cfg| {
        cfg.jit_hold = Duration::from_millis(80);
        // Short pending request TTL (1.2s) so we genuinely approve right before request expiry
        // and let real wall-clock time pass `approval_requests.expires_at` while the 60s
        // single-use Lease + Passkey proof remain active.
        cfg.jit_request_ttl = Duration::from_millis(1_200);
    })
    .await;
    let (_, vault_id) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    let mut passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"late-pk-01");
    let pk_dto = register_passkey(&mut h, "Late Key", &passkey).await;
    let exported_pem = pk_dto["public_key_pem"].as_str().unwrap().to_owned();
    let exported_cred_id = pk_dto["credential_id"].as_str().unwrap().to_owned();

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns",
                "display_name": "DNS",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    let (agent_id, token) = h.agent_with_token("late-bot").await;
    let grant = h
        .grant(
            &agent_id,
            &service_id,
            json!([{ "capability": "delete_record", "effect": "ask", "approval_mode": "once_passkey" }]),
        )
        .await;
    let grant_id = id_of(&grant);

    let path = "/mcp/personal/dns";
    let sess = h.mcp_session(path, &token).await;

    // Case 1: Late Passkey approval right before `approval_requests.expires_at`, followed by
    // request expiry + `purge_expired_full_args` sweep -> Agent retry within 60s MUST still
    // receive `X-MAST-Approval-Proof`!
    let args_1 = json!({ "record_id": 101 });
    let first = h
        .mcp(
            path,
            &token,
            tool_call(71, "delete_record", args_1.clone()),
            Some(&sess),
        )
        .await;
    assert_eq!(first.body["result"]["isError"], true);
    let pending_1 = h.wait_for_pending("dns").await;
    let id_1 = id_of(&pending_1);
    let req_1_expires_at = pending_1["expires_at"].as_i64().unwrap();

    let start_1 = h
        .post(
            &format!("/approvals/{id_1}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    let proof_exp_1 = start_1["proof_challenge"]["expires_at"].as_i64().unwrap();
    let ch_1 = start_1["challenge_id"].as_str().unwrap();
    let wa_1 = start_1["publicKey"]["challenge"].as_str().unwrap();
    h.post(
        &format!("/approvals/{id_1}/passkey-approve/finish"),
        json!({
            "challenge_id": ch_1,
            "credential": passkey.assert_with_options(wa_1, true, None, false),
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Single-use Lease `expires_at` matches `proof_challenge.expires_at` (`now + 60_000`).
    let leases_1 = h
        .state
        .store
        .list_active_leases(&GrantId::from(grant_id.as_str()), "delete_record", now_ms())
        .await
        .unwrap();
    assert_eq!(leases_1.len(), 1);
    assert_eq!(leases_1[0].expires_at, proof_exp_1);

    // Wait past `approval_requests.expires_at` on the real clock and run the expiry sweep.
    let wait_ms = (req_1_expires_at - now_ms() + 50).max(1);
    tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
    assert!(now_ms() > req_1_expires_at);
    h.state
        .store
        .purge_expired_full_args(now_ms())
        .await
        .unwrap();

    let swept_1 = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(id_1.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert!(swept_1.full_args_enc.is_none());
    assert!(
        swept_1.approval_proof_enc.is_some(),
        "proof must remain available while its 60s single-use Lease is unexpired"
    );

    let retry_1 = h
        .mcp(
            path,
            &token,
            tool_call(72, "delete_record", args_1.clone()),
            Some(&sess),
        )
        .await;
    assert_eq!(retry_1.status, StatusCode::OK);
    assert_eq!(retry_1.body["result"]["isError"], false);

    let calls_after_1 = upstream_calls.lock().unwrap().clone();
    let tool_calls_1: Vec<_> = calls_after_1
        .iter()
        .filter(|c| c.method == "tools/call")
        .collect();
    assert_eq!(tool_calls_1.len(), 1);
    let proof_1 = tool_calls_1[0]
        .proof_header
        .as_ref()
        .expect("late-approved retry within 60s must carry X-MAST-Approval-Proof");
    let mut verifier = OfflineProofVerifier::new(&mcp_base, "localhost", &[&localhost_origin]);
    verifier.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier.verify(
            proof_1,
            &agent_id,
            &service_id,
            "delete_record",
            &args_1,
            now_ms(),
        ),
        Ok(())
    );

    // Case 2: Once the 60s Lease/proof window expires (swept at `proof_exp_2 + 1`),
    // `approval_proof_enc` is purged and any claim with missing proof fails closed (403) —
    // NEVER executing upstream without `X-MAST-Approval-Proof`!
    let args_2 = json!({ "record_id": 202 });
    let _ = h
        .mcp(
            path,
            &token,
            tool_call(73, "delete_record", args_2.clone()),
            Some(&sess),
        )
        .await;
    let pending_2 = h.wait_for_pending("dns").await;
    let id_2 = id_of(&pending_2);
    let start_2 = h
        .post(
            &format!("/approvals/{id_2}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    let proof_exp_2 = start_2["proof_challenge"]["expires_at"].as_i64().unwrap();
    h.post(
        &format!("/approvals/{id_2}/passkey-approve/finish"),
        json!({
            "challenge_id": start_2["challenge_id"].as_str().unwrap(),
            "credential": passkey.assert_with_options(
                start_2["publicKey"]["challenge"].as_str().unwrap(),
                true,
                None,
                false,
            ),
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Sweeping at `proof_exp_2 + 1` purges `approval_proof_enc`; attempting to claim the Lease
    // while `approval_proof_enc` is NULL fails closed (403) with zero headerless upstream calls.
    h.state
        .store
        .purge_expired_full_args(proof_exp_2 + 1)
        .await
        .unwrap();
    let purged_2 = h
        .state
        .store
        .get_approval_request(&ApprovalRequestId::from(id_2.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert!(purged_2.approval_proof_enc.is_none());

    let missing_proof_retry = h
        .mcp(
            path,
            &token,
            tool_call(74, "delete_record", args_2.clone()),
            Some(&sess),
        )
        .await;
    assert_eq!(missing_proof_retry.status, StatusCode::FORBIDDEN);
    let tool_calls_after_2 = upstream_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.method == "tools/call")
        .count();
    assert_eq!(
        tool_calls_after_2, 1,
        "missing proof must never reach upstream headerless"
    );
}

// ---------------------------------------------------------------------------
// 10. `resources/read` `once_passkey` proof binds `{"uri":"<uri>"}` canonical
//     arguments and rejects `"{}"` offline (`docs/api-contract.md` §16)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resources_read_once_passkey_signs_uri_object_and_rejects_empty_object_offline() {
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let localhost_origin = format!("http://localhost:{port}");

    let mut passkey = SoftEs256Passkey::new("localhost", &localhost_origin, b"res-pk-01");
    let pk_dto = register_passkey(&mut h, "Resource Key", &passkey).await;
    let exported_pem = pk_dto["public_key_pem"].as_str().unwrap().to_owned();
    let exported_cred_id = pk_dto["credential_id"].as_str().unwrap().to_owned();

    let (mcp_base, upstream_calls) = mock_mcp_upstream().await;
    let svc = h
        .create_service(
            &vault_id,
            json!({
                "slug": "ledger",
                "display_name": "Ledger MCP",
                "service_kind": "mcp_remote",
                "upstream_url": format!("{mcp_base}/mcp"),
                "auth_mode": "none",
                "proxy_config": { "allow_loopback": true },
            }),
        )
        .await;
    let service_id = id_of(&svc);
    let (agent_id, token) = h.agent_with_token("res-bot").await;

    let resource_uri = "https://treasury.example.com/ledgers/2027-q1";
    let resource_capability = format!("resource:{resource_uri}");
    h.grant(
        &agent_id,
        &service_id,
        json!([{
            "capability": resource_capability,
            "effect": "ask",
            "approval_mode": "once_passkey"
        }]),
    )
    .await;

    let path = "/mcp/personal/ledger";
    let sess = h.mcp_session(path, &token).await;
    let held = spawn(h.mcp_request(
        path,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "resources/read",
            "params": { "uri": resource_uri }
        }),
        Some(&sess),
    ));

    let pending = h.wait_for_pending("ledger").await;
    let approval_id = id_of(&pending);
    assert_eq!(pending["approval_mode"], "once_passkey");
    assert_eq!(pending["capability"], resource_capability);
    assert_eq!(pending["call_args"], json!({ "uri": resource_uri }));

    let start = h
        .post(
            &format!("/approvals/{approval_id}/passkey-approve/start"),
            json!({}),
        )
        .await
        .expect_status(StatusCode::OK);
    h.post(
        &format!("/approvals/{approval_id}/passkey-approve/finish"),
        json!({
            "challenge_id": start["challenge_id"].as_str().unwrap(),
            "credential": passkey.assert_with_options(
                start["publicKey"]["challenge"].as_str().unwrap(),
                true,
                None,
                false,
            ),
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    let reply = held.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["result"]["contents"][0]["text"], "resource-ok");

    let observed = upstream_calls.lock().unwrap().clone();
    let res_calls: Vec<_> = observed
        .iter()
        .filter(|c| c.method == "resources/read")
        .collect();
    assert_eq!(res_calls.len(), 1);
    let proof_header = res_calls[0]
        .proof_header
        .as_ref()
        .expect("resources/read must carry X-MAST-Approval-Proof");

    // Verifying with empty `{}` MUST fail `call_hash` verification, whereas `{"uri": resource_uri}`
    // MUST verify cleanly offline!
    let mut verifier_empty =
        OfflineProofVerifier::new(&mcp_base, "localhost", &[&localhost_origin]);
    verifier_empty.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier_empty.verify(
            proof_header,
            &agent_id,
            &service_id,
            &resource_capability,
            &json!({}),
            now_ms(),
        ),
        Err("call_hash mismatch")
    );

    let mut verifier_uri = OfflineProofVerifier::new(&mcp_base, "localhost", &[&localhost_origin]);
    verifier_uri.add_spki_pem_key(&exported_cred_id, &exported_pem);
    assert_eq!(
        verifier_uri.verify(
            proof_header,
            &agent_id,
            &service_id,
            &resource_capability,
            &json!({ "uri": resource_uri }),
            now_ms(),
        ),
        Ok(())
    );
}
