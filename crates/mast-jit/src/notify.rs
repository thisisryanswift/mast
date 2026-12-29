//! Pluggable, fire-and-forget Approval Request alert dispatchers.
//!
//! Dispatchers carry **no approval authority**: they only deliver a sanitized
//! [`ApprovalAlert`] summary plus a deep link into the MAST PWA, where the
//! authoritative Passkey step-up decision happens (ADR 0004).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use mast_core::{
    MastError, MastResult, NotificationChannel, NotificationChannelId, NotificationChannelKind,
    SecretString, UserId,
};
use mast_crypto::Key256;
use mast_egress::{
    EgressClientPool, EgressPolicy, EgressTimeouts, GuardedRequest, check_url_literal,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Header carrying the generic webhook body signature (`sha512=<hex>`).
pub const SIGNATURE_HEADER: &str = "X-MAST-Signature";

const CONFIG_AAD_PREFIX: &[u8] = b"mast-notification-channel-v1\0";
const CONFIG_KEK_VERSION: u32 = 1;
const DEFAULT_NTFY_PRIORITY: u8 = 4;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = concat!("mast/", env!("CARGO_PKG_VERSION"));
const MAX_ALLOW_CIDRS: usize = 64;
/// Shorter ntfy topics are hidden completely: a prefix would give away too much of them.
const MIN_PREVIEWED_TOPIC: usize = 12;

/// Sanitized summary of a pending Approval Request. Never carries Credential material
/// or raw tool arguments — only scrubbed previews and identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAlert {
    pub approval_id: String,
    pub agent_slug: String,
    pub vault_slug: String,
    pub service_slug: String,
    /// In its safe form, see [`mast_policy::safe_capability`].
    pub capability: String,
    pub sanitized_args_preview: String,
    /// This is not the exact call: its arguments or capability were cut, redacted, summarized or
    /// escaped.
    pub preview_truncated: bool,
    /// The exact call contains hidden or misleading characters, or long blank gaps.
    pub has_hidden_chars: bool,
    pub call_hash_short: String,
    pub vault_locked: bool,
    pub review_url: String,
    pub expires_at: i64,
    /// One-tap buttons for this one delivery. Never serialized, so only the ntfy
    /// `Actions` header can carry the tokens.
    #[serde(skip)]
    pub quick_actions: Option<QuickActionTokens>,
}

impl ApprovalAlert {
    /// Whether this alert may offer a one-tap `Approve Once`: only if it shows all of the call,
    /// and approving needs no password.
    pub fn allows_approve_once(&self) -> bool {
        !(self.vault_locked || self.preview_truncated || self.has_hidden_chars)
    }
}

/// Plaintext single-use tokens minted for one recipient on one channel. `Debug` redacts
/// the tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QuickActionTokens {
    pub approve_once_url: Option<String>,
    pub approve_once_token: Option<SecretString>,
    pub deny_url: Option<String>,
    pub deny_token: Option<SecretString>,
}

/// Outcome of one delivery attempt. `detail` never contains URLs or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryResult {
    pub delivered: bool,
    pub status: Option<u16>,
    pub detail: String,
}

/// Exceptions to the public-addresses-only egress rule for one channel, for example a
/// self-hosted ntfy server on a LAN. Only an Admin may set any; the API enforces that.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelEgress {
    #[serde(alias = "allowed_cidrs", skip_serializing_if = "Vec::is_empty")]
    pub allow_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_loopback: bool,
}

impl ChannelEgress {
    pub fn policy(&self) -> MastResult<EgressPolicy> {
        EgressPolicy::parse(&self.allow_cidrs, self.allow_loopback)
    }
}

/// Typed, per-kind Notification Channel configuration. Serialized as JSON and
/// encrypted into `notification_channels.config_enc` (see [`encrypt_channel_config`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChannelConfig {
    Ntfy {
        base_url: String,
        topic: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<u8>,
        #[serde(default)]
        tags: Vec<String>,
        /// Opt-in one-tap `Approve Once` / `Deny` buttons. Anyone who can read the topic
        /// (including the ntfy server) can then decide Approval Requests.
        #[serde(default)]
        allow_quick_actions: bool,
        #[serde(flatten)]
        egress: ChannelEgress,
    },
    Matrix {
        webhook_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_token: Option<String>,
        #[serde(flatten)]
        egress: ChannelEgress,
    },
    Slack {
        webhook_url: String,
        #[serde(flatten)]
        egress: ChannelEgress,
    },
    Webhook {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signing_secret: Option<String>,
        #[serde(flatten)]
        egress: ChannelEgress,
    },
}

impl ChannelConfig {
    pub fn kind(&self) -> NotificationChannelKind {
        match self {
            Self::Ntfy { .. } => NotificationChannelKind::Ntfy,
            Self::Matrix { .. } => NotificationChannelKind::Matrix,
            Self::Slack { .. } => NotificationChannelKind::Slack,
            Self::Webhook { .. } => NotificationChannelKind::Webhook,
        }
    }

    pub fn egress(&self) -> &ChannelEgress {
        match self {
            Self::Ntfy { egress, .. }
            | Self::Matrix { egress, .. }
            | Self::Slack { egress, .. }
            | Self::Webhook { egress, .. } => egress,
        }
    }

    /// Refuses a private or loopback IP literal this channel's egress policy does not
    /// allow. Hostnames are only checked on delivery, when they are resolved.
    pub fn check_target(&self) -> MastResult<()> {
        let url = match self {
            Self::Ntfy { base_url, .. } => base_url,
            Self::Matrix { webhook_url, .. } | Self::Slack { webhook_url, .. } => webhook_url,
            Self::Webhook { url, .. } => url,
        };
        check_url_literal(&parse_http_url(url)?, &self.egress().policy()?)
    }

    /// Whether alerts on this channel may carry one-tap decision tokens.
    pub fn allows_quick_actions(&self) -> bool {
        matches!(
            self,
            Self::Ntfy {
                allow_quick_actions: true,
                ..
            }
        )
    }

    /// Parses the API shape `{ "kind": ..., "config": {...} }` into a validated config.
    pub fn from_kind_and_json(
        kind: NotificationChannelKind,
        config: &serde_json::Value,
    ) -> MastResult<Self> {
        let mut object = config
            .as_object()
            .cloned()
            .ok_or_else(|| MastError::Validation("channel config must be an object".into()))?;
        object.insert("kind".into(), kind.as_str().into());
        let parsed: Self = serde_json::from_value(serde_json::Value::Object(object))
            .map_err(|_| MastError::Validation("invalid notification channel config".into()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Rejects non-HTTP(S) URLs, unsafe ntfy topics, and out-of-range priorities.
    pub fn validate(&self) -> MastResult<()> {
        let egress = self.egress();
        if egress.allow_cidrs.len() > MAX_ALLOW_CIDRS {
            return Err(MastError::Validation("too many egress CIDRs".into()));
        }
        egress.policy()?;
        match self {
            Self::Ntfy {
                base_url,
                topic,
                priority,
                tags,
                allow_quick_actions,
                ..
            } => {
                parse_http_url(base_url)?;
                if *allow_quick_actions && !is_quick_action_safe_url(base_url) {
                    return Err(MastError::Validation(
                        "ntfy quick actions require an https:// server URL (or loopback for local testing)"
                            .into(),
                    ));
                }
                if topic.is_empty()
                    || topic.len() > 64
                    || !topic
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(MastError::Validation(
                        "ntfy topic must be 1-64 characters of [A-Za-z0-9_-]".into(),
                    ));
                }
                if priority.is_some_and(|p| !(1..=5).contains(&p)) {
                    return Err(MastError::Validation("ntfy priority must be 1-5".into()));
                }
                if tags
                    .iter()
                    .any(|t| t.is_empty() || t.contains(',') || !is_header_safe(t))
                {
                    return Err(MastError::Validation(
                        "ntfy tags must be non-empty printable ASCII without commas".into(),
                    ));
                }
                Ok(())
            }
            Self::Matrix { webhook_url, .. } | Self::Slack { webhook_url, .. } => {
                parse_http_url(webhook_url).map(|_| ())
            }
            Self::Webhook { url, .. } => parse_http_url(url).map(|_| ()),
        }
    }

    /// Redacted target for UI DTOs: scheme + host only (no path, query, userinfo,
    /// or tokens); ntfy topics act as shared secrets, so only the start of a
    /// long one is shown.
    pub fn redacted_target_preview(&self) -> String {
        match self {
            Self::Ntfy {
                base_url, topic, ..
            } => {
                let shown = topic
                    .get(..3)
                    .filter(|_| topic.len() >= MIN_PREVIEWED_TOPIC)
                    .unwrap_or_default();
                format!("ntfy {}/{shown}…", origin_preview(base_url))
            }
            Self::Matrix { webhook_url, .. } => format!("matrix {}/…", origin_preview(webhook_url)),
            Self::Slack { webhook_url, .. } => format!("slack {}/…", origin_preview(webhook_url)),
            Self::Webhook {
                url,
                signing_secret,
                ..
            } => format!(
                "webhook {}/…{}",
                origin_preview(url),
                if signing_secret.is_some() {
                    " (signed)"
                } else {
                    ""
                }
            ),
        }
    }
}

impl fmt::Debug for ChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChannelConfig({})", self.redacted_target_preview())
    }
}

impl Drop for ChannelConfig {
    fn drop(&mut self) {
        match self {
            Self::Ntfy {
                base_url,
                topic,
                bearer_token,
                ..
            } => {
                base_url.zeroize();
                topic.zeroize();
                bearer_token.zeroize();
            }
            Self::Matrix {
                webhook_url,
                access_token,
                ..
            } => {
                webhook_url.zeroize();
                access_token.zeroize();
            }
            Self::Slack { webhook_url, .. } => webhook_url.zeroize(),
            Self::Webhook {
                url,
                signing_secret,
                ..
            } => {
                url.zeroize();
                signing_secret.zeroize();
            }
        }
    }
}

/// Quick-action tokens carry live decision authority and MUST traverse HTTPS (with
/// explicit loopback HTTP allowed for local development and tests).
pub fn is_quick_action_safe_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() == "https" && url.host_str().is_some() {
        return true;
    }
    if url.scheme() == "http" {
        let Some(host) = url.host_str() else {
            return false;
        };
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        return trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    false
}

fn parse_http_url(raw: &str) -> MastResult<reqwest::Url> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| MastError::Validation("channel URL is not a valid URL".into()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(MastError::Validation(
            "channel URL must be an http(s) URL with a host".into(),
        ));
    }
    Ok(url)
}

fn origin_preview(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", url.scheme()),
            (Some(host), None) => format!("{}://{host}", url.scheme()),
            _ => "[invalid url]".into(),
        },
        Err(_) => "[invalid url]".into(),
    }
}

fn config_aad(channel_id: &NotificationChannelId, user_id: &UserId) -> Vec<u8> {
    let mut aad = CONFIG_AAD_PREFIX.to_vec();
    aad.extend_from_slice(channel_id.as_str().as_bytes());
    aad.push(0);
    aad.extend_from_slice(user_id.as_str().as_bytes());
    aad
}

/// Encrypts a channel config for `notification_channels.config_enc`, AAD-bound to the
/// channel ID and owning User so a blob cannot be transplanted between rows.
pub fn encrypt_channel_config(
    key: &Key256,
    channel_id: &NotificationChannelId,
    user_id: &UserId,
    config: &ChannelConfig,
) -> MastResult<Vec<u8>> {
    config.validate()?;
    let mut plaintext = serde_json::to_vec(config)
        .map_err(|_| MastError::Internal("channel config serialization failed".into()))?;
    let sealed = mast_crypto::encrypt_blob(
        key,
        &config_aad(channel_id, user_id),
        CONFIG_KEK_VERSION,
        &plaintext,
    );
    plaintext.zeroize();
    sealed
}

/// Decrypts a stored channel config. Fails closed if the decrypted kind disagrees
/// with the row's `kind` column.
pub fn decrypt_channel_config(
    key: &Key256,
    channel: &NotificationChannel,
) -> MastResult<ChannelConfig> {
    let plaintext = mast_crypto::decrypt_blob(
        key,
        &config_aad(&channel.id, &channel.user_id),
        &channel.config_enc,
    )?;
    let config: ChannelConfig = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| MastError::Crypto("channel config is malformed".into()))?;
    if config.kind() != channel.kind {
        return Err(MastError::Crypto("channel config kind mismatch".into()));
    }
    Ok(config)
}

/// Delivers an [`ApprovalAlert`] to one configured channel.
#[async_trait]
pub trait NotificationDispatcher: Send + Sync {
    async fn send(
        &self,
        channel_config: &ChannelConfig,
        alert: &ApprovalAlert,
    ) -> MastResult<DeliveryResult>;
}

/// HTTP dispatcher for ntfy, Matrix, Slack, and signed generic webhooks.
///
/// Sends through [`mast_egress`]: PQ-hybrid TLS, no proxies, and only to addresses the
/// channel's [`ChannelEgress`] allows. Redirects are never followed, so auth headers can't
/// be forwarded to an unexpected host.
#[derive(Clone, Debug)]
pub struct HttpNotificationDispatcher {
    egress: Arc<EgressClientPool>,
}

impl HttpNotificationDispatcher {
    pub fn new() -> MastResult<Self> {
        Ok(Self {
            egress: Arc::default(),
        })
    }

    async fn deliver(&self, request: GuardedRequest) -> MastResult<DeliveryResult> {
        match request.send().await {
            Ok(response) => {
                let status = response.status();
                Ok(DeliveryResult {
                    delivered: status.is_success(),
                    status: Some(status.as_u16()),
                    detail: if status.is_success() {
                        "delivered".into()
                    } else {
                        format!("receiver responded with HTTP {}", status.as_u16())
                    },
                })
            }
            Err(error) => Err(mast_egress::blocked_error(&error).unwrap_or_else(|| {
                MastError::Upstream(format!(
                    "notification delivery failed: {}",
                    error.without_url()
                ))
            })),
        }
    }
}

#[async_trait]
impl NotificationDispatcher for HttpNotificationDispatcher {
    async fn send(
        &self,
        channel_config: &ChannelConfig,
        alert: &ApprovalAlert,
    ) -> MastResult<DeliveryResult> {
        channel_config.validate()?;
        let client = self.egress.client(
            &channel_config.egress().policy()?,
            EgressTimeouts {
                total: Some(HTTP_TIMEOUT),
                ..EgressTimeouts::default()
            },
        )?;
        let request = match channel_config {
            ChannelConfig::Ntfy {
                base_url,
                topic,
                bearer_token,
                priority,
                tags,
                allow_quick_actions,
                ..
            } => {
                let url = format!("{}/{topic}", base_url.trim_end_matches('/'));
                let mut request = client
                    .post(parse_http_url(&url)?)?
                    .header("Title", header_safe(&ntfy_title(alert)))
                    .header("Click", header_safe(&alert.review_url))
                    .header(
                        "Priority",
                        priority.unwrap_or(DEFAULT_NTFY_PRIORITY).to_string(),
                    )
                    .header("Content-Type", "text/plain; charset=utf-8")
                    .body(ntfy_body(alert));
                if !tags.is_empty() {
                    request = request.header("Tags", tags.join(","));
                }
                if *allow_quick_actions
                    && is_quick_action_safe_url(base_url)
                    && let Some(tokens) = &alert.quick_actions
                    && tokens
                        .deny_url
                        .as_deref()
                        .is_none_or(is_quick_action_safe_url)
                    && tokens
                        .approve_once_url
                        .as_deref()
                        .is_none_or(is_quick_action_safe_url)
                {
                    request = request.header("Actions", ntfy_actions(alert, tokens)?);
                }
                if let Some(token) = bearer_token {
                    request = request.bearer_auth(token);
                }
                request
            }
            ChannelConfig::Slack { webhook_url, .. } => {
                client.post(parse_http_url(webhook_url)?)?.json(&json!({
                    "text": format!(
                        "{}\n<{}|Review in MAST>",
                        slack_escape(&summary_text(alert)),
                        alert.review_url
                    ),
                }))
            }
            ChannelConfig::Matrix {
                webhook_url,
                access_token,
                ..
            } => {
                let text = format!("{}\nReview: {}", summary_text(alert), alert.review_url);
                let mut request = client.post(parse_http_url(webhook_url)?)?.json(&json!({
                    "msgtype": "m.text",
                    "text": text,
                    "body": text,
                    "review_url": alert.review_url,
                }));
                if let Some(token) = access_token {
                    request = request.bearer_auth(token);
                }
                request
            }
            ChannelConfig::Webhook {
                url,
                signing_secret,
                ..
            } => {
                let body = serde_json::to_vec(&json!({
                    "type": "approval.requested",
                    "approval": alert,
                }))
                .map_err(|_| MastError::Internal("webhook payload serialization failed".into()))?;
                let mut request = client
                    .post(parse_http_url(url)?)?
                    .header("Content-Type", "application/json");
                if let Some(secret) = signing_secret {
                    request = request.header(
                        SIGNATURE_HEADER,
                        sign_webhook_body(secret.as_bytes(), &body),
                    );
                }
                request.body(body)
            }
        };
        self.deliver(request.header("User-Agent", USER_AGENT)).await
    }
}

/// `sha512=<hex HMAC-SHA-512(secret, body)>` as sent in [`SIGNATURE_HEADER`].
pub fn sign_webhook_body(secret: &[u8], body: &[u8]) -> String {
    format!("sha512={}", hex::encode(hmac_sha512(secret, body)))
}

/// HMAC-SHA-512 (RFC 2104) over `sha2`.
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let inner = Sha512::new()
        .chain_update(ipad)
        .chain_update(message)
        .finalize();
    let outer = Sha512::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize();
    block_key.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer.into()
}

fn ntfy_title(alert: &ApprovalAlert) -> String {
    format!(
        "MAST approval: {} wants {}",
        alert.agent_slug, alert.capability
    )
}

/// Concise human-readable alert body (shared by ntfy, Slack, and Matrix).
pub fn ntfy_body(alert: &ApprovalAlert) -> String {
    let mut body = format!(
        "Agent: {}\nService: {}/{}\nCapability: {}\nArgs: {}\nCall: {}",
        alert.agent_slug,
        alert.vault_slug,
        alert.service_slug,
        alert.capability,
        alert.sanitized_args_preview,
        alert.call_hash_short,
    );
    if alert.vault_locked {
        body.push_str("\n[Vault Locked]");
    }
    if alert.preview_truncated {
        body.push_str("\n[Preview truncated — open Inspect to view full arguments]");
    }
    if alert.has_hidden_chars {
        body.push_str(
            "\n[Warning: hidden or misleading characters detected — inspect before approving]",
        );
    }
    body
}

fn summary_text(alert: &ApprovalAlert) -> String {
    format!("*{}*\n{}", ntfy_title(alert), ntfy_body(alert))
}

/// Escapes Slack's control characters so Agent-controlled text cannot forge links or
/// channel mentions next to the real review link.
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// ntfy's `Actions` header (at most three actions). There is no `Approve Once` button unless
/// [`ApprovalAlert::allows_approve_once`], even if a token for it exists.
fn ntfy_actions(
    alert: &ApprovalAlert,
    tokens: &QuickActionTokens,
) -> MastResult<reqwest::header::HeaderValue> {
    let mut actions = Zeroizing::new(String::new());
    let mut push_decision = |label: &str, url: &Option<String>, token: &Option<SecretString>| {
        if let (Some(url), Some(token)) = (url, token) {
            for part in [
                "http, ",
                label,
                ", ",
                &action_url(url),
                ", method=POST, headers.Authorization=Bearer ",
                token.expose_secret(),
                ", clear=true; ",
            ] {
                actions.push_str(part);
            }
        }
    };
    if alert.allows_approve_once() {
        push_decision(
            "Approve Once",
            &tokens.approve_once_url,
            &tokens.approve_once_token,
        );
    }
    push_decision("Deny", &tokens.deny_url, &tokens.deny_token);
    actions.push_str(if alert.vault_locked {
        "view, Unlock & Approve, "
    } else {
        "view, Inspect, "
    });
    actions.push_str(&action_url(&alert.review_url));
    let mut value = reqwest::header::HeaderValue::from_str(&actions)
        .map_err(|_| MastError::Internal("invalid ntfy actions header".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Percent-encodes everything that could end the URL field of an ntfy action, or the header.
fn action_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for byte in url.bytes() {
        if byte.is_ascii_graphic() && !matches!(byte, b',' | b';' | b'"' | b'\'') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn is_header_safe(value: &str) -> bool {
    value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

fn header_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

/// Sends a synthetic alert for `POST /api/v1/notifications/channels/:id/test`.
/// Transport errors are folded into `delivered: false` with a sanitized detail.
pub async fn test_channel(
    dispatcher: &dyn NotificationDispatcher,
    channel_config: &ChannelConfig,
    public_base_url: &str,
) -> DeliveryResult {
    let alert = ApprovalAlert {
        approval_id: "test".into(),
        agent_slug: "mast-test".into(),
        vault_slug: "test-vault".into(),
        service_slug: "test-service".into(),
        capability: "notification.test".into(),
        sanitized_args_preview: "{}".into(),
        preview_truncated: false,
        has_hidden_chars: false,
        call_hash_short: "000000000000".into(),
        vault_locked: false,
        review_url: format!("{}/approvals", public_base_url.trim_end_matches('/')),
        expires_at: 0,
        // Nothing to decide, so a test ping never carries action tokens.
        quick_actions: None,
    };
    match dispatcher.send(channel_config, &alert).await {
        Ok(result) => result,
        Err(error) => DeliveryResult {
            delivered: false,
            status: None,
            detail: error.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha512_matches_rfc4231_case_2() {
        assert_eq!(
            hex::encode(hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    #[test]
    fn hmac_sha512_hashes_long_keys_rfc4231_case_6() {
        assert_eq!(
            hex::encode(hmac_sha512(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }
}
