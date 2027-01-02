//! Pluggable, fire-and-forget Approval Request alert dispatchers.
//!
//! Dispatchers carry **no approval authority**: they only deliver a sanitized
//! [`ApprovalAlert`] summary plus a deep link into the MAST PWA, where the
//! authoritative Passkey step-up decision happens (ADR 0004).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use mast_core::{
    ChannelTargetPreview, MastError, MastResult, NotificationChannel, NotificationChannelId,
    NotificationChannelKind, SecretString, UserId, UserRole, sanitize_token_label,
    sanitize_token_prefix,
};
use mast_crypto::Key256;
use mast_egress::{
    EgressClientPool, EgressPolicy, EgressTimeouts, GuardedRequest, check_url_literal,
};
use mast_store::UserRepo;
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

/// Sanitized summary of a pending Approval Request. Never carries Credential material
/// or raw tool arguments — only scrubbed previews and identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAlert {
    pub approval_id: String,
    pub agent_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_label: Option<String>,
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

    /// Returns a copy with `agent_token_id`, `agent_token_prefix`, and `agent_token_label`
    /// scrubbed of control, newline, and bidirectional/invisible characters.
    pub fn sanitized(&self) -> Self {
        let mut clean = self.clone();
        clean.agent_token_id = self
            .agent_token_id
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && !s.starts_with(mast_core::AGENT_TOKEN_PREFIX)
                    && s.bytes().all(|b| b.is_ascii_graphic())
            })
            .map(str::to_owned);
        clean.agent_token_prefix = self
            .agent_token_prefix
            .as_deref()
            .and_then(sanitize_token_prefix);
        clean.agent_token_label = self
            .agent_token_label
            .as_deref()
            .and_then(sanitize_token_label);
        clean
    }

    /// Human-readable Agent + token attribution for notification titles and bodies:
    /// `<agent_slug> (<token_label>)`, falling back to `<agent_slug> (<token_prefix>)` when
    /// unlabeled, or `<agent_slug>` when no AgentToken is present.
    pub fn agent_display(&self) -> String {
        let badge = self
            .agent_token_label
            .as_deref()
            .and_then(sanitize_token_label)
            .or_else(|| {
                self.agent_token_prefix
                    .as_deref()
                    .and_then(sanitize_token_prefix)
            });
        match badge {
            Some(token) => format!("{} ({token})", self.agent_slug),
            None => self.agent_slug.clone(),
        }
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
/// self-hosted ntfy server on a LAN. Only an Admin may set any; the API enforces that. They
/// hold only as long as the channel's owner is one, see [`ChannelConfig::revoke_stale_egress`].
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

    /// The allowed networks as they were entered, unlike in [`Self::policy`].
    pub fn networks(&self) -> MastResult<Vec<IpNet>> {
        self.allow_cidrs
            .iter()
            .map(|cidr| cidr.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| MastError::Validation("invalid egress CIDR".into()))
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

    /// Drops the egress exceptions unless `owner`, whose channel this is, is an enabled Admin
    /// now. Whoever was demoted or disabled can then still deliver to public addresses, but
    /// private ones are refused. Call this right before each delivery.
    pub async fn revoke_stale_egress<S: UserRepo + ?Sized>(
        &mut self,
        store: &S,
        owner: &UserId,
    ) -> MastResult<()> {
        if self.egress() == &ChannelEgress::default() {
            return Ok(());
        }
        let owner = store.get_user_by_id(owner).await?;
        if !owner.is_some_and(|u| u.role == UserRole::Admin && u.disabled_at.is_none()) {
            *self.egress_mut() = ChannelEgress::default();
        }
        Ok(())
    }

    fn egress_mut(&mut self) -> &mut ChannelEgress {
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

    /// The delivery endpoint URL for this channel.
    pub fn endpoint_url(&self) -> &str {
        match self {
            Self::Ntfy { base_url, .. } => base_url,
            Self::Matrix { webhook_url, .. } | Self::Slack { webhook_url, .. } => webhook_url,
            Self::Webhook { url, .. } => url,
        }
    }

    /// Whether this channel currently stores secret material (bearer/access token, HMAC signing
    /// secret, or a Slack incoming webhook URL).
    pub fn has_secret(&self) -> bool {
        match self {
            Self::Ntfy { bearer_token, .. } => bearer_token.is_some(),
            Self::Matrix { access_token, .. } => access_token.is_some(),
            Self::Slack { .. } => true,
            Self::Webhook { signing_secret, .. } => signing_secret.is_some(),
        }
    }

    /// Whether `next` would deliver somewhere else than this does. Two topics of one ntfy server
    /// are two targets, and two spellings of one URL are not.
    pub fn delivery_target_changed(&self, next: &Self) -> bool {
        match (self.target(), next.target()) {
            (Some(target), Some(next)) => target != next,
            // A URL that cannot be read is never known to be the same.
            _ => true,
        }
    }

    fn target(&self) -> Option<(NotificationChannelKind, String, &str)> {
        let url = String::from(parse_http_url(self.endpoint_url()).ok()?);
        Some(match self {
            // Delivery joins the two in the same way.
            Self::Ntfy { topic, .. } => (self.kind(), url.trim_end_matches('/').into(), topic),
            _ => (self.kind(), url, ""),
        })
    }

    /// The part of the configuration that may be shown, for editing. Whatever can be a secret is
    /// write-only: tokens and signing secrets, ntfy topics, and everything of a URL but its
    /// origin. Nothing is shown of a Slack, webhook or custom Matrix URL.
    pub fn public_config(&self) -> serde_json::Value {
        let mut out = serde_json::Map::new();
        match self {
            Self::Ntfy {
                base_url,
                priority,
                tags,
                ..
            } => {
                if let Some(origin) = public_origin(base_url, |path| path == "/") {
                    out.insert("server_url".into(), origin.into());
                }
                if let Some(p) = priority {
                    out.insert("priority".into(), (*p).into());
                }
                if !tags.is_empty() {
                    out.insert("tags".into(), tags.clone().into());
                }
            }
            Self::Matrix { webhook_url, .. } => {
                if let Some((_, room_id)) = parse_matrix_room_url(webhook_url) {
                    // Of the whole URL, as parsing it drops what a homeserver URL should not have.
                    let at_root = |path: &str| path.starts_with(MATRIX_ROOMS_PATH);
                    if let Some(origin) = public_origin(webhook_url, at_root) {
                        out.insert("homeserver_url".into(), origin.into());
                    }
                    out.insert("room_id".into(), room_id.into());
                }
            }
            Self::Slack { .. } | Self::Webhook { .. } => {}
        }
        serde_json::Value::Object(out)
    }

    /// Applies a partial canonicalized config patch, preserving stored secrets unless explicitly
    /// replaced or cleared. Refuses changing the target origin while keeping an existing secret so
    /// a stored credential is never forwarded to a different host.
    ///
    /// Returns `(updated_config, secret_updated)`.
    pub fn merge_patch(
        &self,
        patch: &serde_json::Map<String, serde_json::Value>,
    ) -> MastResult<(Self, bool)> {
        let mut next = self.clone();
        let mut secret_updated = false;
        let mut secret_supplied = false;
        let mut clear_secret = false;

        let take_non_empty_str = |key: &str, value: &serde_json::Value| -> MastResult<String> {
            let s = value
                .as_str()
                .map(str::trim)
                .ok_or_else(|| MastError::Validation(format!("{key} must be a string")))?;
            if s.is_empty() {
                return Err(MastError::Validation(format!("{key} cannot be empty")));
            }
            Ok(s.to_owned())
        };

        let take_bool = |key: &str, value: &serde_json::Value| -> MastResult<bool> {
            value
                .as_bool()
                .ok_or_else(|| MastError::Validation(format!("{key} must be a boolean")))
        };

        let update_egress = |egress: &mut ChannelEgress,
                             key: &str,
                             value: &serde_json::Value|
         -> MastResult<bool> {
            match key {
                "allow_cidrs" => {
                    let arr = value.as_array().ok_or_else(|| {
                        MastError::Validation("allowed_cidrs must be an array of strings".into())
                    })?;
                    let mut cidrs = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                MastError::Validation(
                                    "allowed_cidrs entries must be non-empty strings".into(),
                                )
                            })?;
                        cidrs.push(s.to_owned());
                    }
                    egress.allow_cidrs = cidrs;
                    Ok(true)
                }
                "allow_loopback" => {
                    egress.allow_loopback = take_bool("allow_loopback", value)?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        };

        if let Some(v) = patch.get("clear_secret") {
            clear_secret = take_bool("clear_secret", v)?;
        }

        match &mut next {
            Self::Ntfy {
                base_url,
                topic,
                bearer_token,
                priority,
                tags,
                allow_quick_actions,
                egress,
            } => {
                for (k, v) in patch {
                    if k == "clear_secret" || update_egress(egress, k, v)? {
                        continue;
                    }
                    match k.as_str() {
                        "base_url" => *base_url = take_non_empty_str("server_url", v)?,
                        "topic" => *topic = take_non_empty_str("topic", v)?,
                        "bearer_token" => {
                            if let Some(s) = v.as_str().map(str::trim) {
                                if !s.is_empty() {
                                    *bearer_token = Some(s.to_owned());
                                    secret_supplied = true;
                                    secret_updated = true;
                                }
                            } else if !v.is_null() {
                                return Err(MastError::Validation(
                                    "access_token must be a string".into(),
                                ));
                            }
                        }
                        "priority" => {
                            if v.is_null() || v.as_str() == Some("") {
                                *priority = None;
                            } else if let Some(n) = v.as_u64().and_then(|n| u8::try_from(n).ok()) {
                                *priority = Some(n);
                            } else {
                                return Err(MastError::Validation(
                                    "ntfy priority must be 1-5".into(),
                                ));
                            }
                        }
                        "tags" => {
                            if v.is_null() {
                                tags.clear();
                            } else if let Some(arr) = v.as_array() {
                                let mut parsed = Vec::with_capacity(arr.len());
                                for item in arr {
                                    let s = item.as_str().map(str::trim).ok_or_else(|| {
                                        MastError::Validation("ntfy tags must be strings".into())
                                    })?;
                                    if !s.is_empty() {
                                        parsed.push(s.to_owned());
                                    }
                                }
                                *tags = parsed;
                            } else {
                                return Err(MastError::Validation(
                                    "ntfy tags must be an array of strings".into(),
                                ));
                            }
                        }
                        "allow_quick_actions" => {
                            *allow_quick_actions = take_bool("allow_quick_actions", v)?;
                        }
                        _ => {
                            return Err(MastError::Validation(format!(
                                "unknown ntfy channel config field: {k}"
                            )));
                        }
                    }
                }
                if clear_secret {
                    if secret_supplied {
                        return Err(MastError::Validation(
                            "cannot set access_token and clear_secret together".into(),
                        ));
                    }
                    if bearer_token.take().is_some() {
                        secret_updated = true;
                    }
                }
            }
            Self::Matrix {
                webhook_url,
                access_token,
                egress,
            } => {
                for (k, v) in patch {
                    if k == "clear_secret" || update_egress(egress, k, v)? {
                        continue;
                    }
                    match k.as_str() {
                        "webhook_url" => *webhook_url = take_non_empty_str("webhook_url", v)?,
                        "access_token" => {
                            if let Some(s) = v.as_str().map(str::trim) {
                                if !s.is_empty() {
                                    *access_token = Some(s.to_owned());
                                    secret_supplied = true;
                                    secret_updated = true;
                                }
                            } else if !v.is_null() {
                                return Err(MastError::Validation(
                                    "access_token must be a string".into(),
                                ));
                            }
                        }
                        _ => {
                            return Err(MastError::Validation(format!(
                                "unknown matrix channel config field: {k}"
                            )));
                        }
                    }
                }
                if clear_secret {
                    if secret_supplied {
                        return Err(MastError::Validation(
                            "cannot set access_token and clear_secret together".into(),
                        ));
                    }
                    if access_token.take().is_some() {
                        secret_updated = true;
                    }
                }
            }
            Self::Slack {
                webhook_url,
                egress,
            } => {
                if clear_secret {
                    return Err(MastError::Validation(
                        "Slack incoming webhook URL is required and cannot be cleared".into(),
                    ));
                }
                for (k, v) in patch {
                    if k == "clear_secret" || update_egress(egress, k, v)? {
                        continue;
                    }
                    match k.as_str() {
                        "webhook_url" => {
                            if let Some(s) = v.as_str().map(str::trim) {
                                if !s.is_empty() {
                                    *webhook_url = s.to_owned();
                                    secret_supplied = true;
                                    secret_updated = true;
                                }
                            } else if !v.is_null() {
                                return Err(MastError::Validation(
                                    "webhook_url must be a string".into(),
                                ));
                            }
                        }
                        _ => {
                            return Err(MastError::Validation(format!(
                                "unknown slack channel config field: {k}"
                            )));
                        }
                    }
                }
            }
            Self::Webhook {
                url,
                signing_secret,
                egress,
            } => {
                for (k, v) in patch {
                    if k == "clear_secret" || update_egress(egress, k, v)? {
                        continue;
                    }
                    match k.as_str() {
                        "url" => *url = take_non_empty_str("url", v)?,
                        "signing_secret" => {
                            if let Some(s) = v.as_str().map(str::trim) {
                                if !s.is_empty() {
                                    *signing_secret = Some(s.to_owned());
                                    secret_supplied = true;
                                    secret_updated = true;
                                }
                            } else if !v.is_null() {
                                return Err(MastError::Validation(
                                    "hmac_secret must be a string".into(),
                                ));
                            }
                        }
                        _ => {
                            return Err(MastError::Validation(format!(
                                "unknown webhook channel config field: {k}"
                            )));
                        }
                    }
                }
                if clear_secret {
                    if secret_supplied {
                        return Err(MastError::Validation(
                            "cannot set hmac_secret and clear_secret together".into(),
                        ));
                    }
                    if signing_secret.take().is_some() {
                        secret_updated = true;
                    }
                }
            }
        }

        next.validate()?;

        // Never carry a stored secret across an origin change: re-enter or clear it explicitly.
        if !matches!(self, Self::Slack { .. })
            && self.has_secret()
            && !secret_supplied
            && !clear_secret
            && url_origin(self.endpoint_url())? != url_origin(next.endpoint_url())?
        {
            return Err(MastError::Validation(
                "Changing the channel server origin requires re-entering or clearing the stored secret"
                    .into(),
            ));
        }

        Ok((next, secret_updated))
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

    /// Where alerts go, for people and Audit Events.
    pub fn target_preview(&self) -> ChannelTargetPreview {
        match self {
            Self::Ntfy {
                base_url, topic, ..
            } => ChannelTargetPreview::ntfy(base_url, topic),
            Self::Matrix { webhook_url, .. } => ChannelTargetPreview::matrix(webhook_url),
            Self::Slack { webhook_url, .. } => ChannelTargetPreview::slack(webhook_url),
            Self::Webhook {
                url,
                signing_secret,
                ..
            } => ChannelTargetPreview::webhook(url, signing_secret.is_some()),
        }
    }
}

impl fmt::Debug for ChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChannelConfig({})", self.target_preview())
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

fn url_origin(raw: &str) -> MastResult<(String, String, Option<u16>)> {
    let url = parse_http_url(raw)?;
    Ok((
        url.scheme().to_owned(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default(),
    ))
}

/// The origin of a channel URL, if the URL has nothing else in it that could be a credential: no
/// user information, query or fragment, no path that `expected_path` refuses, and no host that
/// looks like a credential.
fn public_origin(raw: &str, expected_path: impl Fn(&str) -> bool) -> Option<String> {
    let url = parse_http_url(raw).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !expected_path(url.path())
        // Otherwise the host cannot be checked as it was written.
        || !raw.contains("://")
    {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    // A preview has another text in place of a suspicious host.
    let preview = ChannelTargetPreview::webhook(raw, false);
    (preview.as_str() == format!("webhook {origin}/…")).then_some(origin)
}

/// Where the rooms are in the path of a Matrix client-server URL.
pub const MATRIX_ROOMS_PATH: &str = "/_matrix/client/v3/rooms/";

/// Parses a standard Matrix client-server send URL
/// `{homeserver_url}/_matrix/client/v3/rooms/{encoded_room}/send/m.room.message`
/// back into `(homeserver_url, room_id)`.
pub fn parse_matrix_room_url(raw: &str) -> Option<(String, String)> {
    const SUFFIX: &str = "/send/m.room.message";
    let url = reqwest::Url::parse(raw).ok()?;
    let path = url.path();
    let (base_path, rest) = path.split_once(MATRIX_ROOMS_PATH)?;
    let encoded_room = rest.strip_suffix(SUFFIX)?;
    if encoded_room.is_empty() || encoded_room.contains('/') {
        return None;
    }
    let room_id = percent_decode_utf8(encoded_room)?;
    let base_path = base_path.to_owned();
    let mut home = url;
    let _ = home.set_username("");
    let _ = home.set_password(None);
    home.set_query(None);
    home.set_fragment(None);
    home.set_path(&base_path);
    Some((home.to_string().trim_end_matches('/').to_owned(), room_id))
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
        let sanitized = alert.sanitized();
        let alert = &sanitized;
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
        alert.agent_display(),
        alert.capability
    )
}

/// Concise human-readable alert body (shared by ntfy, Slack, and Matrix).
pub fn ntfy_body(alert: &ApprovalAlert) -> String {
    let mut body = format!(
        "Agent: {}\nService: {}/{}\nCapability: {}\nArgs: {}\nCall: {}",
        alert.agent_display(),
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
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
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

    fn ntfy(base_url: &str) -> ChannelConfig {
        ChannelConfig::Ntfy {
            base_url: base_url.into(),
            topic: "s3cret_topic".into(),
            bearer_token: Some("tk_secret".into()),
            priority: Some(5),
            tags: vec!["warning".into()],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        }
    }

    fn matrix(webhook_url: &str) -> ChannelConfig {
        ChannelConfig::Matrix {
            webhook_url: webhook_url.into(),
            access_token: Some("syt_secret".into()),
            egress: ChannelEgress::default(),
        }
    }

    fn webhook(url: &str) -> ChannelConfig {
        ChannelConfig::Webhook {
            url: url.into(),
            signing_secret: Some("hmac_secret".into()),
            egress: ChannelEgress::default(),
        }
    }

    fn patched(config: &ChannelConfig, patch: serde_json::Value) -> ChannelConfig {
        config.merge_patch(patch.as_object().unwrap()).unwrap().0
    }

    #[test]
    fn public_config_shows_an_ntfy_server_only_as_a_clean_origin_and_never_the_topic() {
        for (base_url, shown) in [
            ("https://ntfy.example.com", "https://ntfy.example.com"),
            ("https://ntfy.example.com/", "https://ntfy.example.com"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ] {
            assert_eq!(
                ntfy(base_url).public_config(),
                json!({"server_url": shown, "priority": 5, "tags": ["warning"]}),
            );
        }
        for base_url in [
            "https://user:pass@ntfy.example.com",
            "https://user@ntfy.example.com",
            "https://ntfy.example.com/pa7h-token",
            "https://ntfy.example.com/?auth=token",
            "https://ntfy.example.com/#token",
            "https://ghp_abcdefghijklmnop.example.com",
            // Parsing makes the host lowercase, which hides what this is.
            "https://AKIAABCDEFGHIJKLMNOP.example.com",
            "https:AKIAABCDEFGHIJKLMNOP.example.com",
        ] {
            assert_eq!(
                ntfy(base_url).public_config(),
                json!({"priority": 5, "tags": ["warning"]}),
                "{base_url}"
            );
        }
    }

    #[test]
    fn public_config_shows_only_standard_matrix_room_urls() {
        let path = "_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message";
        assert_eq!(
            matrix(&format!("https://matrix.example.org/{path}")).public_config(),
            json!({"homeserver_url": "https://matrix.example.org", "room_id": "!room:example.org"}),
        );
        for url in [
            format!("https://user:pass@matrix.example.org/{path}"),
            format!("https://matrix.example.org/pa7h-token/{path}"),
            format!("https://matrix.example.org/{path}?access_token=token"),
            format!("https://matrix.example.org/{path}#token"),
            format!("https://AKIAABCDEFGHIJKLMNOP.example.org/{path}"),
        ] {
            let shown = matrix(&url).public_config();
            assert_eq!(shown, json!({"room_id": "!room:example.org"}), "{url}");
        }
        for custom in [
            "https://matrix.example.org/hook/pa7h-token/?key=query-token",
            "https://matrix.example.org/",
        ] {
            assert_eq!(matrix(custom).public_config(), json!({}), "{custom}");
        }
    }

    #[test]
    fn public_config_shows_nothing_of_slack_and_webhook_urls() {
        let slack = ChannelConfig::Slack {
            webhook_url: "https://hooks.slack.com/services/T00/B00/SECRET".into(),
            egress: ChannelEgress::default(),
        };
        assert!(slack.has_secret());
        assert_eq!(slack.public_config(), json!({}));
        for url in [
            "https://hooks.example.com/pa7h-token/?key=query-token",
            "https://hooks.example.com",
        ] {
            assert_eq!(webhook(url).public_config(), json!({}), "{url}");
        }
    }

    #[test]
    fn write_only_targets_survive_a_patch_unchanged_and_can_be_replaced() {
        let hook = "https://hooks.example.com/pa7h-token/?key=query-token";
        let slashed = "https://hooks.example.com/pa7h-token/";
        for (config, key) in [
            (webhook(hook), "url"),
            (webhook(slashed), "url"),
            (matrix(hook), "webhook_url"),
            (matrix(slashed), "webhook_url"),
        ] {
            for patch in [json!({}), json!({"allow_loopback": true})] {
                let kept = patched(&config, patch);
                assert_eq!(kept.endpoint_url(), config.endpoint_url());
                assert!(!config.delivery_target_changed(&kept));
            }
            let moved = "https://hooks.example.com/next/";
            let moved_config = patched(&config, json!({ (key): moved }));
            assert_eq!(moved_config.endpoint_url(), moved);
            assert!(config.delivery_target_changed(&moved_config));
        }

        let config = ntfy("https://ntfy.example.com/pa7h-token/");
        let kept = patched(&config, json!({"priority": 2}));
        assert!(!config.delivery_target_changed(&kept));
        let respelled = patched(
            &config,
            json!({"base_url": "HTTPS://ntfy.example.com:443/pa7h-token"}),
        );
        assert!(!config.delivery_target_changed(&respelled));
        for patch in [
            json!({"topic": "another_topic"}),
            json!({"base_url": "https://ntfy.example.com"}),
        ] {
            let moved = patched(&config, patch.clone());
            assert!(config.delivery_target_changed(&moved), "{patch}");
            assert!(moved.has_secret());
        }
    }

    #[test]
    fn merge_patch_preserves_secret_and_refuses_origin_change_without_secret_action() {
        let ntfy = ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.com".into(),
            topic: "old".into(),
            bearer_token: Some("tk_secret".into()),
            priority: Some(4),
            tags: vec![],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        };
        // Changing topic on same origin preserves bearer_token.
        let patch = json!({ "topic": "new_topic", "allow_quick_actions": true });
        let (updated, secret_updated) = ntfy.merge_patch(patch.as_object().unwrap()).unwrap();
        assert!(!secret_updated);
        assert!(updated.has_secret());
        assert!(updated.allows_quick_actions());
        assert!(matches!(&updated, ChannelConfig::Ntfy { topic, .. } if topic == "new_topic"));

        // Changing origin without replacing or clearing secret fails closed.
        let move_host = json!({ "base_url": "https://other.example.com" });
        let err = ntfy
            .merge_patch(move_host.as_object().unwrap())
            .unwrap_err();
        assert!(matches!(err, MastError::Validation(_)));

        // Changing origin while clearing secret succeeds.
        let move_clear = json!({ "base_url": "https://other.example.com", "clear_secret": true });
        let (cleared, secret_updated) = ntfy.merge_patch(move_clear.as_object().unwrap()).unwrap();
        assert!(secret_updated);
        assert!(!cleared.has_secret());
    }
}
