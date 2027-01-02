//! Every Audit Event that MAST records.
//!
//! An [`AuditRecord`] variant names something that happened and borrows the domain objects it
//! happened to. What is stored about it is decided only here: the event name, the decision, whom
//! it is attributed to, and which fields of those objects become metadata. A caller can neither
//! misspell an event nor add metadata of its own.
//!
//! Keeping secrets out follows from that. No variant takes a [`SecretString`], a
//! [`CallArgs`] or free-form JSON:
//!
//! ```compile_fail,E0308
//! # use mast_core::{AuditRecord, SecretString, UserId};
//! let (user, password) = (UserId::new(), SecretString::from("hunter2"));
//! AuditRecord::CliLoginDenied { user: &user, label: Some(&password) };
//! ```
//!
//! What an Agent chose, such as the arguments of a call, is [`Scrubbed`], which only the scrubber
//! can make:
//!
//! ```compile_fail,E0308
//! # use mast_core::{AuditRedactionMode, CallArgs, CallRecord};
//! let args = CallArgs::new(serde_json::json!({ "body": "private" }));
//! let mode = AuditRedactionMode::TruncatedScrubbed;
//! let mut record = CallRecord::undecided("send_mail", args.value(), mode);
//! record.arguments = args.value().clone();
//! ```
//!
//! The same goes for a [`ProxiedRequest`], which has the method and path of an HTTP request but
//! never its query, headers or body.
//!
//! What an Admin or a session says is typed as well. The target of a channel, for example, is a
//! [`ChannelTargetPreview`], which cannot hold more than the origin of a URL, and a step-up method
//! is one of a closed set:
//!
//! ```compile_fail,E0308
//! # use mast_core::{AuditRecord, NotificationChannel};
//! # fn created(channel: &NotificationChannel) {
//! AuditRecord::ChannelCreated {
//!     channel,
//!     target: "https://hooks.example.com/private",
//!     allow_quick_actions: false,
//!     allowed_cidrs: &[],
//!     allow_loopback: false,
//! };
//! # }
//! ```
//!
//! ```compile_fail,E0308
//! # use mast_core::{AuditRecord, SessionId, UserId};
//! # fn approved(user: &UserId, session: &SessionId) {
//! AuditRecord::CliLoginApproved {
//!     user,
//!     session,
//!     label: None,
//!     step_up_method: Some("private"),
//! };
//! # }
//! ```
//!
//! Capabilities, tool names, labels and the like inside other objects are scrubbed here.
//! Reasons are `&'static str`, so they cannot quote a request. Objects with secret fields, such as
//! an [`AgentToken`], are taken whole, and only their harmless fields are read. `Debug` shows what
//! would be stored and nothing else.
//!
//! [`AuditRecord::at`] renders the row that `AuditRepo` links into the `SHA-512` hash chain. The
//! chain covers all of it, so the names, reasons and metadata keys here are a stored format:
//! clients filter on them, and older events keep the ones they have.
//!
//! [`SecretString`]: crate::SecretString
//! [`CallArgs`]: crate::CallArgs

use std::borrow::Cow;
use std::fmt;

use ipnet::IpNet;
use serde::Serialize;
use serde_json::{Value, json};

use crate::call_args::CallArgsLimit;
use crate::channel_target::ChannelTargetPreview;
use crate::crypto_types::{CryptoSuiteId, WrapperKind};
use crate::domain::*;
use crate::error::MastError;
use crate::id::*;
use crate::scrubber::{
    OidcProviderId, Scrubbed, has_credential, rescrub_capability, safe_capability, safe_client_id,
    safe_rule_capability, safe_text, sanitize_token_label, sanitize_token_prefix,
    scrub_ssh_request,
};

/// Of User keypairs and Recovery Kits.
const PQ_SUITE: CryptoSuiteId = CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1;

/// What Audit Events say about a call: its scrubbed form and what decided it.
#[derive(Clone, Debug)]
pub struct CallRecord {
    pub capability: Scrubbed<String>,
    pub arguments: Scrubbed<Value>,
    pub matched_rule: Option<PolicyRuleId>,
    pub lease: Option<LeaseId>,
    pub approval: Option<ApprovalRequestId>,
    /// The [`MastError::api_code`](crate::MastError::api_code) of why there is no Credential.
    pub credential_error: Option<&'static str>,
}

impl CallRecord {
    /// For a call that nothing has been decided about. Takes it as the Agent made it, and keeps
    /// only the scrubbed form.
    pub fn undecided(capability: &str, args: &Value, mode: AuditRedactionMode) -> Self {
        Self {
            capability: Scrubbed::capability(capability),
            arguments: Scrubbed::arguments(args, mode),
            matched_rule: None,
            lease: None,
            approval: None,
            credential_error: None,
        }
    }

    pub fn metadata(&self) -> Value {
        let mut metadata = json!({
            "arguments": self.arguments.get(),
            "matched_rule_id": self.matched_rule,
            "lease_id": self.lease,
            "approval_id": self.approval,
        });
        if let Some(code) = self.credential_error {
            metadata["credential_error"] = code.into();
        }
        metadata
    }
}

/// Who calls what. Such events belong to the owner of the Vault, not of the Agent.
#[derive(Clone, Copy)]
pub struct CallTarget<'a> {
    pub agent: &'a Agent,
    pub token: Option<&'a AgentTokenAttribution>,
    pub vault: &'a Vault,
    /// In `vault`.
    pub service: &'a Service,
}

/// Stands in for a path segment that is not fit to be kept.
const REDACTED: &str = "[REDACTED]";
/// The longest path an Audit Event shows, without the marker for the rest.
const MAX_PATH_CHARS: usize = 512;

/// What an Agent asked the HTTP proxy for, reduced to what may be kept for good: a well-known
/// method, and the path without the segments that hold or may hold Credential material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxiedRequest {
    method: &'static str,
    /// `None` if MAST did not see one.
    path: Option<String>,
}

impl ProxiedRequest {
    /// Keeps only the path of `target`, which may be a whole URL. Segments that are malformed or
    /// look like a credential are redacted. Use [`Self::redact`] for values that are known.
    pub fn new(method: &str, target: &str) -> Self {
        let target = target.split(['?', '#']).next().unwrap_or_default();
        let path = match target.split_once("://") {
            Some((scheme, rest)) if !scheme.contains('/') => {
                rest.find('/').map_or("/", |start| &rest[start..])
            }
            _ => target,
        };
        let mut segments = Vec::new();
        for segment in path.split('/') {
            let decoded = percent_decoded(segment).filter(|text| !text.contains(['?', '#', '%']));
            let Some(decoded) = decoded else {
                // The rest can belong to a query or a secret that this segment began.
                segments.push(REDACTED);
                break;
            };
            segments.push(if is_plain_segment(&decoded) {
                segment
            } else {
                REDACTED
            });
        }
        let mut request = Self {
            method: known_method(method),
            path: Some(segments.join("/")),
        };
        request.redact_authority(path);
        request
    }

    /// Redacts the first name in the path if `raw_path`, the path before its slashes were
    /// normalized, is a network-path reference such as `//example.com:8443/items`. Without a dot
    /// or colon, the name is taken for that of an ordinary path with repeated slashes.
    pub fn redact_authority(&mut self, raw_path: &str) {
        let is_authority = raw_path.starts_with("//")
            && first_name(raw_path).is_some_and(|(_, name)| name.contains(['.', ':']));
        if let Some(path) = self.path.as_mut().filter(|_| is_authority)
            && let Some((index, _)) = first_name(path)
        {
            let mut segments: Vec<_> = path.split('/').collect();
            segments[index] = REDACTED;
            *path = segments.join("/");
        }
    }

    /// An opaque `CONNECT` tunnel, whose requests MAST cannot read.
    pub fn tunnel() -> Self {
        Self {
            method: "CONNECT",
            path: None,
        }
    }

    /// Redacts the segments with `value` in them, percent-encoded or not. If `value` has slashes,
    /// so that it can span segments, a part of it is enough to redact the whole path. For the
    /// placeholder and the Credential of a Service.
    pub fn redact(&mut self, value: &str) {
        let Some(path) = self.path.as_mut().filter(|_| !value.is_empty()) else {
            return;
        };
        let has = |text: &str, value: &str| {
            text.contains(value) || percent_decoded(text).is_some_and(|text| text.contains(value))
        };
        // Another part can be redacted already, so look for each of them. Short ones are only
        // found together, without slashes because canonical paths can have fewer than `value`.
        let spans = value.contains('/')
            && (has(&path.replace('/', ""), &value.replace('/', ""))
                || value
                    .split('/')
                    .any(|part| part.len() >= 4 && has(path, part)));
        if spans {
            self.withhold_path();
            return;
        }
        let segments = path.split('/');
        let redacted: Vec<_> = segments
            .map(|segment| {
                if has(segment, value) {
                    REDACTED
                } else {
                    segment
                }
            })
            .collect();
        *path = redacted.join("/");
    }

    /// For when it is not known what to redact.
    pub fn withhold_path(&mut self) {
        self.path = Some(format!("/{REDACTED}"));
    }

    fn metadata(&self) -> Value {
        let mut metadata = json!({ "method": self.method });
        if let Some(path) = &self.path {
            // Everything secret is gone by now, so this cannot leave a part of it.
            metadata["path"] = match path.char_indices().nth(MAX_PATH_CHARS) {
                Some((end, _)) => format!("{}...[truncated]", &path[..end]).into(),
                None => path.as_str().into(),
            };
        }
        metadata
    }
}

/// HTTP allows any word as a method, so an Agent could write anything there.
fn known_method(method: &str) -> &'static str {
    const KNOWN: [&str; 9] = [
        "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE",
    ];
    let known = KNOWN.into_iter().find(|known| *known == method);
    known.unwrap_or("[other]")
}

/// `None` if an escape is malformed or the result is not UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            u8::try_from((digit()? << 4) | digit()?).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

/// The first segment that is more than dots, decoded, and its index. Canonical paths do not have
/// the ones before it.
fn first_name(path: &str) -> Option<(usize, String)> {
    path.split('/')
        .map(|segment| percent_decoded(segment).unwrap_or_else(|| segment.to_owned()))
        .enumerate()
        .find(|(_, name)| !matches!(name.as_str(), "" | "." | ".."))
}

/// Whether a decoded path segment can be shown. One with an at sign after something else can be
/// the user information and host of `//user@host/path`, even if the slashes were normalized.
fn is_plain_segment(segment: &str) -> bool {
    !segment.contains(|c: char| c.is_control() || matches!(c, '/' | '\\' | ';'))
        && !segment.trim_start_matches('@').contains('@')
        && !has_credential(segment)
        && safe_text(segment) == segment
        && !has_opaque_token(segment)
}

/// Whether part of `segment` is as long and mixed as no word is. That redacts some harmless IDs,
/// too, but not UUIDs with hyphens, numbers or names.
fn has_opaque_token(segment: &str) -> bool {
    let has = |run: &str, kind: fn(&u8) -> bool| run.as_bytes().iter().any(kind);
    let base64url = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mixed_case = segment.split(|c| !base64url(c)).any(|run| {
        run.len() >= 20
            && has(run, u8::is_ascii_digit)
            && has(run, u8::is_ascii_lowercase)
            && has(run, u8::is_ascii_uppercase)
    });
    // Such as in hexadecimal.
    let unbroken = segment
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|run| {
            run.len() >= 32 && has(run, u8::is_ascii_digit) && has(run, u8::is_ascii_alphabetic)
        });
    mixed_case || unbroken
}

/// The kinds of calls that Policy Rules, Leases and approvers decide about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityKind {
    McpTool,
    McpPrompt,
    McpResource,
    SecretCheckout,
}

impl CapabilityKind {
    pub fn event_type(self) -> &'static str {
        match self {
            Self::McpTool => "mcp.tool_call",
            Self::McpPrompt => "mcp.prompts_get",
            Self::McpResource => "mcp.resources_read",
            Self::SecretCheckout => CHECKOUT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallOutcome {
    Allowed,
    /// Nobody has decided yet.
    Pending,
    /// With the reason.
    Denied(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginMethod {
    Password,
    Passkey,
    PasswordAndCode(MfaFactor),
    PasswordAndPasskey,
}

/// What a User was asked for to step up, where failing at it is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUpChallenge {
    Password,
    Totp,
}

/// What the step-up of a session rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUpMethod {
    Password,
    Totp,
    RecoveryCode,
    Passkey,
    Oidc,
}

impl StepUpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::Passkey => "passkey",
            Self::Oidc => "oidc",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "password" => Some(Self::Password),
            "totp" => Some(Self::Totp),
            "recovery_code" => Some(Self::RecoveryCode),
            "passkey" => Some(Self::Passkey),
            "oidc" => Some(Self::Oidc),
            _ => None,
        }
    }
}

/// A route of the Agent plane. Audit Events name the route and not the path that was requested:
/// before the token is verified, a path can hold anything, such as a misplaced token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRoute {
    McpService,
    /// With the username of the Vault's owner, as in all `UserX`.
    UserMcpService,
    McpBundle,
    UserMcpBundle,
    ProxyService,
    UserProxyService,
    SshCaPublicKey,
    SshSign,
    SecretCheckout,
}

impl AgentRoute {
    /// Without a transport suffix or upstream path.
    pub fn template(self) -> &'static str {
        match self {
            Self::McpService => "/mcp/{vault}/{service}",
            Self::UserMcpService => "/mcp/u/{username}/{vault}/{service}",
            Self::McpBundle => "/mcp/bundles/{bundle}",
            Self::UserMcpBundle => "/mcp/u/{username}/bundles/{bundle}",
            Self::ProxyService => "/proxy/{vault}/{service}",
            Self::UserProxyService => "/proxy/u/{username}/{vault}/{service}",
            Self::SshCaPublicKey => "/api/v1/services/{id}/ssh/ca-pubkey",
            Self::SshSign => "/api/v1/services/{id}/ssh/sign",
            Self::SecretCheckout => "/api/v1/services/{id}/secret/checkout",
        }
    }
}

/// The second factor of a login, unless it was a recovery code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaVerification {
    Totp { recovery_codes_remaining: i64 },
    Passkey,
}

/// What a recovery code was spent on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryCodeUse {
    Login { recovery_codes_remaining: i64 },
    DisableMfa,
    RegenerateCodes,
}

/// The second factor someone tried to log in with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginFactor {
    /// From an authenticator app, or a recovery code.
    Code,
    Passkey,
}

/// What a second factor was refused for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaFailure {
    LoginRefused {
        reason: &'static str,
        /// Before the login has to start over.
        attempts_remaining: u8,
        factor: LoginFactor,
    },
    LoginLockedOut,
    Enroll,
    Disable,
    RegenerateCodes,
}

/// How the User got the upstream's OAuth 2.1 authorization back to MAST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthCallback {
    PasteRedirect,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotatedCredential {
    StaticSecret,
    GenericLogin,
    SshCa,
}

/// Why an alert did not arrive. Dispatchers and receivers can say anything about it, URLs and
/// tokens included, so none of their words are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationFailure {
    /// The stored channel cannot be decrypted.
    ChannelUnreadable,
    ChannelInvalid,
    /// The channel's egress policy does not allow the receiver's address.
    AddressBlocked,
    Unreachable,
    /// The receiver answered with this HTTP status.
    Refused(u16),
    Other,
}

impl NotificationFailure {
    /// Looks only at the kind of `error`.
    pub fn from_error(error: &MastError) -> Self {
        match error {
            MastError::Validation(_) => Self::ChannelInvalid,
            MastError::Forbidden(_) | MastError::EgressForbidden(_) => Self::AddressBlocked,
            MastError::Upstream(_) => Self::Unreachable,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for NotificationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ChannelUnreadable => "channel config could not be decrypted",
            Self::ChannelInvalid => "channel config is invalid",
            Self::AddressBlocked => "receiver address is blocked by the egress policy",
            Self::Unreachable => "receiver could not be reached",
            Self::Refused(status) => {
                return write!(f, "receiver responded with HTTP {status}");
            }
            Self::Other => "alert could not be delivered",
        })
    }
}

/// Exact names of tools that a catalog sync found different. Audit Events and `Debug` only get
/// their safe form: the upstream chooses them.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct CatalogChanges {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    /// Whether a list was cut.
    pub truncated: bool,
}

impl CatalogChanges {
    fn meta(&self) -> Value {
        let safe = |names: &[String]| -> Value {
            names.iter().map(|name| safe_capability(name)).collect()
        };
        json!({
            "added": safe(&self.added),
            "removed": safe(&self.removed),
            "changed": safe(&self.changed),
            "truncated": self.truncated,
        })
    }
}

impl fmt::Debug for CatalogChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CatalogChanges").field(&self.meta()).finish()
    }
}

/// What a User asked to edit about a Grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantEdit {
    Settings,
    Rules,
}

/// Something to record in an Audit Event.
///
/// `actor` is the User who did it. Variants without one take it from the object they are about.
/// `code` and the `Err` of an outcome are a [`MastError::api_code`](crate::MastError::api_code).
#[derive(Clone, Copy)]
pub enum AuditRecord<'a> {
    AuditArchived {
        from_seq: i64,
        to_seq: i64,
        archived_count: i64,
        checkpoint_hash_hex: &'a str,
        archive_sha256_hex: &'a str,
    },
    AuditCheckpointSigned {
        actor: &'a UserId,
        checkpoint: &'a LiveAuditCheckpoint,
    },
    // Users, sessions and login
    SetupCompleted {
        admin: &'a User,
        vault: &'a Vault,
    },
    UserPqKeyCreated {
        user: &'a UserId,
    },
    LoggedIn {
        user: &'a UserId,
        method: LoginMethod,
    },
    OidcLoggedIn {
        user: &'a UserId,
        provider: &'a OidcProviderId,
    },
    PasswordLoginDenied {
        /// `None` if there is no User with that name, which is not recorded.
        user: Option<&'a UserId>,
    },
    /// The password was right, but the account does not accept it alone.
    PasswordOnlyLoginDenied {
        user: &'a UserId,
    },
    OidcLoginDenied {
        provider: &'a OidcProviderId,
        reason: &'static str,
    },
    AgentTokenDenied {
        /// If the token was recognized.
        agent: Option<&'a AgentId>,
        token: Option<&'a AgentTokenAttribution>,
        owner: Option<&'a UserId>,
        route: AgentRoute,
        reason: &'static str,
    },
    /// With an authenticator app. Other ways to step up are not recorded.
    StepUpVerified {
        user: &'a UserId,
    },
    StepUpFailed {
        user: &'a UserId,
        method: StepUpChallenge,
    },
    PasswordChanged {
        user: &'a UserId,
        /// Whether the User had no keypair to seal again.
        pq_key_created: bool,
    },
    PasswordChangeFailed {
        user: &'a UserId,
    },
    PasskeyRegistered {
        passkey: &'a UserPasskey,
    },
    PasskeyDeleted {
        user: &'a UserId,
        passkey: &'a PasskeyId,
    },
    CliLoginApproved {
        user: &'a UserId,
        session: &'a SessionId,
        /// As shown to the User who approved it.
        label: Option<&'a str>,
        step_up_method: Option<StepUpMethod>,
    },
    CliLoginDenied {
        user: &'a UserId,
        label: Option<&'a str>,
    },

    // Second factors
    MfaEnrolled {
        user: &'a UserId,
        recovery_codes_issued: usize,
    },
    MfaDisabled {
        user: &'a UserId,
        verified_by: MfaFactor,
    },
    /// With `mast` on the server itself.
    MfaDisabledOffline {
        user: &'a User,
        /// Whether there was anything to disable.
        changed: bool,
    },
    /// By an admin, for another User.
    UserMfaResetByAdmin {
        actor: &'a UserId,
        target: &'a User,
        /// Whether there was anything to reset.
        changed: bool,
    },
    MfaVerified {
        user: &'a UserId,
        by: MfaVerification,
    },
    MfaFailed {
        user: &'a UserId,
        failure: MfaFailure,
    },
    MfaLockedOut {
        user: &'a UserId,
        failed_attempts: i64,
        locked_until: i64,
    },
    MfaPolicyUpdated {
        user: &'a UserId,
        require_strong_auth: bool,
    },
    RecoveryCodeUsed {
        user: &'a UserId,
        spent_on: RecoveryCodeUse,
    },
    RecoveryCodesRegenerated {
        user: &'a UserId,
        recovery_codes_issued: usize,
        verified_by: MfaFactor,
    },

    // Invites, Agents and Bundles
    InviteCreated {
        invite: &'a UserInvite,
    },
    InviteDeleted {
        actor: &'a UserId,
        invite: &'a UserInviteId,
    },
    UserRegistered {
        user: &'a User,
        /// The new User's default Vault.
        vault: &'a VaultId,
        invite: &'a UserInviteId,
    },
    /// By an admin, for a User (self-edits allow profile fields only).
    UserUpdated {
        actor: &'a UserId,
        /// As stored by the update.
        target: &'a User,
        profile_changed: bool,
        role_changed: bool,
        /// Whether this disabled or re-enabled the User.
        disabled_changed: bool,
    },
    AgentCreated {
        actor: &'a UserId,
        agent: &'a Agent,
    },
    AgentUpdated {
        actor: &'a UserId,
        agent: &'a Agent,
        /// Whether this disabled or re-enabled the Agent.
        disabled_changed: bool,
    },
    AgentDeleted {
        actor: &'a UserId,
        agent: &'a Agent,
    },
    AgentTokenCreated {
        actor: &'a UserId,
        token: &'a AgentToken,
    },
    AgentTokenRevoked {
        actor: &'a UserId,
        token: &'a AgentToken,
    },
    BundleCreated {
        bundle: &'a Bundle,
        service_count: usize,
    },
    BundleUpdated {
        bundle: &'a Bundle,
        services_replaced: bool,
    },
    BundleDeleted {
        bundle: &'a Bundle,
    },

    // Vaults
    VaultCreated {
        actor: &'a UserId,
        vault: &'a Vault,
        /// Whether the Vault Key is wrapped for the creator's keypair.
        member_pq_wrapped: bool,
    },
    VaultUpdated {
        actor: &'a UserId,
        vault: &'a Vault,
    },
    VaultDeleted {
        actor: &'a UserId,
        vault: &'a Vault,
    },
    VaultLocked {
        actor: &'a UserId,
        vault: &'a Vault,
    },
    VaultUnlocked {
        actor: &'a UserId,
        vault: &'a Vault,
    },
    VaultUnlockFailed {
        actor: &'a UserId,
        vault: &'a Vault,
    },
    /// Unlocked in the same step as `approval` was approved.
    VaultUnlockedForApproval {
        by: &'a UserId,
        vault: &'a Vault,
        approval: &'a ApprovalRequest,
    },
    VaultUnlockFailedForApproval {
        by: &'a UserId,
        vault: &'a Vault,
        approval: &'a ApprovalRequest,
    },
    VaultPanicLocked {
        actor: &'a UserId,
        /// Those that were unlocked.
        locked: &'a [VaultId],
    },
    VaultKeyRotated {
        actor: &'a UserId,
        vault: &'a VaultId,
        kek_version: i64,
        reencrypted_credentials: usize,
        wrapper_count: usize,
    },
    RecoveryKitExported {
        actor: &'a UserId,
        vault: &'a VaultId,
        /// Whether MAST made the keypair, and so showed its secret half once.
        generated_keypair: bool,
    },
    /// With `mast` on the server itself, which knows no User.
    RecoveryKitExportedOffline {
        vault: &'a Vault,
        generated_keypair: bool,
    },
    /// A Recovery Kit restored the Vault Key, with `mast` on the server itself.
    VaultRecovered {
        vault: &'a Vault,
        /// What the Vault Key is wrapped with from now on.
        wrapper_kind: WrapperKind,
        verified_credentials: usize,
    },
    VaultMemberAdded {
        actor: &'a UserId,
        member: &'a VaultMember,
        pq_wrapped: bool,
    },
    VaultMemberUpdated {
        actor: &'a UserId,
        member: &'a VaultMember,
        previous: VaultMemberRole,
    },
    VaultMemberRemoved {
        actor: &'a UserId,
        vault: &'a VaultId,
        member: &'a UserId,
    },

    // Services, Credentials and Grants
    ServiceCreated {
        actor: &'a UserId,
        service: &'a Service,
        ssh_ca_generated: bool,
    },
    ServiceUpdated {
        actor: &'a UserId,
        service: &'a Service,
        credentials_invalidated: bool,
        proxy_config_updated: bool,
        oauth_client_updated: bool,
    },
    ServiceDeleted {
        actor: &'a UserId,
        service: &'a Service,
    },
    ServiceOAuthConnected {
        actor: &'a UserId,
        service: &'a Service,
        credential: &'a CredentialId,
        tools_discovered: usize,
        via: OAuthCallback,
    },
    ServiceToolsSynced {
        actor: &'a UserId,
        service: &'a Service,
        tool_count: usize,
        changes: &'a CatalogChanges,
    },
    CredentialRotated {
        actor: &'a UserId,
        service: &'a Service,
        rotated: &'a [RotatedCredential],
    },
    /// By the User who granted it.
    GrantCreated {
        grant: &'a Grant,
        vault: &'a VaultId,
        /// Whether the Agent is another User's.
        cross_user: bool,
        rules: &'a [PolicyRule],
    },
    GrantEdited {
        actor: &'a UserId,
        edit: GrantEdit,
        before: &'a Grant,
        after: &'a Grant,
        vault: &'a VaultId,
        /// If they are not the same as before.
        new_rules: Option<&'a [PolicyRule]>,
    },
    GrantDeleted {
        actor: &'a UserId,
        grant: &'a Grant,
        /// `None` if the Service is gone already.
        vault: Option<&'a VaultId>,
    },

    // Notifications
    ChannelCreated {
        channel: &'a NotificationChannel,
        target: &'a ChannelTargetPreview,
        allow_quick_actions: bool,
        allowed_cidrs: &'a [IpNet],
        allow_loopback: bool,
    },
    ChannelUpdated {
        channel: &'a NotificationChannel,
        target: &'a ChannelTargetPreview,
        allow_quick_actions: bool,
        allowed_cidrs: &'a [IpNet],
        allow_loopback: bool,
        secret_updated: bool,
    },
    ChannelDeleted {
        channel: &'a NotificationChannel,
    },
    ChannelDeliveryFailed {
        recipient: &'a UserId,
        channel: &'a NotificationChannelId,
        approval: &'a ApprovalRequestId,
        failure: NotificationFailure,
    },

    // Inbound OAuth 2.1
    InboundClientRegistered {
        client: &'a InboundOAuthClient,
    },
    InboundClientAuthorized {
        code: &'a InboundOAuthCode,
        client_kind: InboundOAuthClientKind,
    },
    InboundTokenIssued {
        code: &'a InboundOAuthCode,
        token: &'a AgentToken,
    },

    // Approval Requests
    ApprovalRequested {
        target: CallTarget<'a>,
        approval: &'a ApprovalRequest,
    },
    ApprovalArgsTooLarge {
        target: CallTarget<'a>,
        capability: &'a Scrubbed<String>,
        grant: &'a GrantId,
        limit: CallArgsLimit,
    },
    ApprovalCooldownBlocked {
        target: CallTarget<'a>,
        capability: &'a Scrubbed<String>,
        /// The denied request for the same call.
        denied: &'a ApprovalRequest,
        cooldown_until: i64,
    },
    ApprovalRateLimited {
        target: CallTarget<'a>,
        capability: &'a Scrubbed<String>,
        grant: &'a Grant,
        pending: i64,
    },
    ApprovalDecided {
        by: &'a UserId,
        vault: &'a Vault,
        approval: &'a ApprovalRequest,
        /// `None` if it was denied.
        approved: Option<(DecisionScope, &'a LeaseId)>,
        vault_unlocked: bool,
        via: DecisionVia,
    },
    QuickDecisionDenied {
        /// `None` if it was not recognized.
        token: Option<&'a ApprovalActionToken>,
        reason: &'static str,
    },

    // Calls of Agents
    CapabilityDecided {
        kind: CapabilityKind,
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
        outcome: CallOutcome,
        record: &'a CallRecord,
    },
    /// The Agent's token stopped being valid while its call was held.
    CallTokenDenied {
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
        reason: &'static str,
        record: &'a CallRecord,
    },
    /// A checkout that never got to a decision.
    CheckoutRefused {
        target: CallTarget<'a>,
        code: &'static str,
        record: &'a CallRecord,
    },
    McpToolsListed {
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
    },
    McpResourcesListed {
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
        /// Whether templates were asked for rather than resources.
        templates: bool,
        /// By the upstream. Otherwise the Agent got an empty catalog.
        supported: bool,
    },
    McpPromptsListed {
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
        supported: bool,
    },
    McpServiceDisabled {
        target: CallTarget<'a>,
    },
    BundleToolsListed {
        agent: &'a AgentId,
        token: Option<&'a AgentTokenAttribution>,
        bundle: &'a Bundle,
        tool_count: usize,
    },
    BundleCallDenied {
        agent: &'a AgentId,
        token: Option<&'a AgentTokenAttribution>,
        bundle: &'a Bundle,
        reason: &'static str,
    },
    HttpProxyCalled {
        target: CallTarget<'a>,
        request: &'a ProxiedRequest,
        credential: Option<&'a CredentialId>,
        outcome: Result<(), &'static str>,
    },
    HttpProxyServiceDisabled {
        target: CallTarget<'a>,
        request: &'a ProxiedRequest,
    },
    /// To a host that no Service covers.
    HttpProxyPassedThrough {
        agent: &'a AgentId,
        token: Option<&'a AgentTokenAttribution>,
        vault: &'a Vault,
        request: &'a ProxiedRequest,
    },
    SshCertSigned {
        target: CallTarget<'a>,
        credential: Option<&'a CredentialId>,
        /// As requested, like `ttl_seconds`. The redaction mode of the Service applies.
        principals: &'a [String],
        ttl_seconds: u64,
        /// Of the certificate.
        serial: Result<u64, &'static str>,
    },
}

// Names that more than one kind of record is stored under.
const AUTH_DENIED: &str = "auth.denied";
const CHECKOUT: &str = "secret.break_glass_checkout";
const HTTP_PROXY_CALL: &str = "http.proxy_call";
const RECOVERY_KIT_EXPORTED: &str = "vault.recovery_kit_exported";
const VAULT_UNLOCKED: &str = "vault.unlocked";
const VAULT_UNLOCK_FAILED: &str = "vault.unlock_failed";

const HTTP_PROXY: &str = "http:proxy";

use AuditDecision::{Allow, Ask, Deny, Error, Info};

impl AuditRecord<'_> {
    /// The new Audit Event for this, as of `occurred_at` (Unix milliseconds).
    pub fn at(self, occurred_at: i64) -> NewAuditEvent {
        let Row {
            event_type,
            decision,
            reason,
            scope,
            meta,
        } = self.row();
        NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at,
            event_type: event_type.to_owned(),
            actor_kind: scope.actor_kind,
            actor_id: scope.actor_id.map(str::to_owned),
            agent_token_id: scope.token_id.cloned(),
            agent_token_prefix: scope.token_prefix,
            agent_token_label: scope.token_label,
            owner_user_id: scope.owner.cloned(),
            vault_id: scope.vault.cloned(),
            service_id: scope.service.cloned(),
            credential_id: scope.credential.cloned(),
            capability: scope.capability.map(Cow::into_owned),
            decision,
            reason: reason.to_owned(),
            sanitized_meta_json: meta.to_string(),
        }
    }

    fn row(&self) -> Row<'_> {
        match *self {
            Self::AuditArchived {
                from_seq,
                to_seq,
                archived_count,
                checkpoint_hash_hex,
                archive_sha256_hex,
            } => Row {
                event_type: "audit.archived",
                decision: Info,
                reason: "Audit Events archived",
                scope: Scope::unknown(ActorKind::System),
                meta: json!({
                    "from_seq": from_seq,
                    "to_seq": to_seq,
                    "archived_count": archived_count,
                    "checkpoint_hash_hex": checkpoint_hash_hex,
                    "archive_sha256_hex": archive_sha256_hex,
                }),
            },
            Self::AuditCheckpointSigned { actor, checkpoint } => Row {
                event_type: "audit.checkpoint_signed",
                decision: Info,
                reason: "live Audit Log checkpoint signed",
                scope: Scope::user(actor),
                meta: json!({
                    "seq": checkpoint.seq,
                    "event_hash_hex": hex(&checkpoint.event_hash),
                    "suite_id": checkpoint.signature.suite_id.as_str(),
                    "key_id": checkpoint.signature.key_id,
                }),
            },
            Self::SetupCompleted { admin, vault } => Row {
                event_type: "auth.setup",
                decision: Info,
                reason: "initial admin user created",
                scope: Scope::user(&admin.id).vault(&vault.id),
                meta: json!({ "username": admin.username, "default_vault": vault.slug }),
            },
            Self::UserPqKeyCreated { user } => Row {
                event_type: "auth.pq_key_created",
                decision: Info,
                reason: "hybrid ML-KEM-768 + X25519 user keypair created",
                scope: Scope::user(user),
                meta: json!({ "suite_id": PQ_SUITE.as_str() }),
            },
            Self::LoggedIn { user, method } => {
                let (reason, method) = match method {
                    LoginMethod::Password => ("password login", "password"),
                    LoginMethod::Passkey => ("passkey login", "passkey"),
                    LoginMethod::PasswordAndCode(MfaFactor::Totp) => {
                        ("password + MFA login", "password+totp")
                    }
                    LoginMethod::PasswordAndCode(MfaFactor::RecoveryCode) => {
                        ("password + MFA login", "password+recovery_code")
                    }
                    LoginMethod::PasswordAndPasskey => {
                        ("password + Passkey login", "password+passkey")
                    }
                };
                Row {
                    event_type: "auth.login",
                    decision: Info,
                    reason,
                    scope: Scope::user(user),
                    meta: json!({ "method": method }),
                }
            }
            Self::OidcLoggedIn { user, provider } => Row {
                event_type: "auth.oidc_login",
                decision: Info,
                reason: "OIDC SSO login",
                scope: Scope::user(user),
                meta: json!({ "method": "oidc", "provider": provider.as_str() }),
            },
            Self::PasswordLoginDenied { user } => Row {
                event_type: AUTH_DENIED,
                decision: Deny,
                reason: "invalid username or password",
                scope: user.map_or(Scope::unknown(ActorKind::User), Scope::user),
                meta: json!({ "method": "password" }),
            },
            Self::PasswordOnlyLoginDenied { user } => Row {
                event_type: AUTH_DENIED,
                decision: Deny,
                reason: "password-only login disabled by account policy",
                scope: Scope::user(user),
                meta: json!({ "method": "password", "reason": "require_strong_auth" }),
            },
            Self::OidcLoginDenied { provider, reason } => Row {
                event_type: AUTH_DENIED,
                decision: Deny,
                reason,
                scope: Scope::unknown(ActorKind::User),
                meta: json!({ "method": "oidc", "provider": provider.as_str() }),
            },
            Self::AgentTokenDenied {
                agent,
                token,
                owner,
                route,
                reason,
            } => Row {
                event_type: AUTH_DENIED,
                decision: Deny,
                reason,
                scope: Scope {
                    actor_id: agent.map(AgentId::as_str),
                    owner,
                    ..Scope::unknown(ActorKind::Agent)
                }
                .token(token),
                meta: json!({ "path": route.template() }),
            },
            Self::StepUpVerified { user } => Row {
                event_type: "auth.step_up",
                decision: Info,
                reason: "TOTP step-up verified",
                scope: Scope::user(user),
                meta: json!({ "method": "totp" }),
            },
            Self::StepUpFailed { user, method } => {
                let (reason, method) = match method {
                    StepUpChallenge::Password => ("password step-up failed", "password"),
                    StepUpChallenge::Totp => ("TOTP step-up failed", "totp"),
                };
                Row {
                    event_type: "auth.step_up_failed",
                    decision: Deny,
                    reason,
                    scope: Scope::user(user),
                    meta: json!({ "method": method }),
                }
            }
            Self::PasswordChanged {
                user,
                pq_key_created,
            } => Row {
                event_type: "auth.password_changed",
                decision: Info,
                reason: "account password changed; other sessions revoked",
                scope: Scope::user(user),
                meta: json!({ "pq_key_created": pq_key_created }),
            },
            Self::PasswordChangeFailed { user } => Row {
                event_type: "auth.password_change_failed",
                decision: Deny,
                reason: "current password was wrong",
                scope: Scope::user(user),
                meta: json!({}),
            },
            Self::PasskeyRegistered { passkey } => Row {
                event_type: "auth.passkey_registered",
                decision: Info,
                reason: "passkey registered",
                scope: Scope::user(&passkey.user_id),
                meta: json!({
                    "passkey_id": passkey.id,
                    "label": safe_text(&passkey.label),
                    "cose_alg": passkey.cose_alg,
                }),
            },
            Self::PasskeyDeleted { user, passkey } => Row {
                event_type: "auth.passkey_deleted",
                decision: Info,
                reason: "passkey deleted",
                scope: Scope::user(user),
                meta: json!({ "passkey_id": passkey }),
            },
            Self::CliLoginApproved {
                user,
                session,
                label,
                step_up_method,
            } => Row {
                event_type: "cli_login_approved",
                decision: Allow,
                reason: "CLI login approved in the browser",
                scope: Scope::user(user),
                meta: json!({
                    "session_id": session,
                    "label": label.map(safe_text),
                    "step_up_method": step_up_method.map(StepUpMethod::as_str),
                }),
            },
            Self::CliLoginDenied { user, label } => Row {
                event_type: "cli_login_denied",
                decision: Deny,
                reason: "CLI login denied in the browser",
                scope: Scope::user(user),
                meta: json!({ "label": label.map(safe_text) }),
            },

            Self::MfaEnrolled {
                user,
                recovery_codes_issued,
            } => Row {
                event_type: "mfa.enrolled",
                decision: Info,
                reason: "TOTP 2FA enabled, recovery codes issued, and other sessions revoked",
                scope: Scope::user(user),
                meta: json!({ "recovery_codes_issued": recovery_codes_issued }),
            },
            Self::MfaDisabled { user, verified_by } => Row {
                event_type: "mfa.disabled",
                decision: Info,
                reason: "TOTP 2FA disabled and recovery codes revoked",
                scope: Scope::user(user),
                meta: json!({ "verified_by": verified_by.as_str() }),
            },
            Self::MfaDisabledOffline { user, changed } => Row {
                event_type: "mfa.disabled_offline",
                decision: Info,
                reason: "2FA and strong-auth login policy disabled offline (CLI break-glass)",
                scope: Scope::cli(&user.id),
                meta: json!({ "username": user.username, "changed": changed }),
            },
            Self::UserMfaResetByAdmin {
                actor,
                target,
                changed,
            } => Row {
                event_type: "mfa.reset_by_admin",
                decision: Info,
                reason: "2FA and strong-auth login policy reset by an admin",
                scope: Scope::user(actor),
                meta: json!({
                    "user_id": target.id,
                    "username": target.username,
                    "changed": changed,
                }),
            },
            Self::MfaVerified { user, by } => {
                let (reason, meta) = match by {
                    MfaVerification::Totp {
                        recovery_codes_remaining,
                    } => (
                        "TOTP code verified at login",
                        json!({
                            "factor": MfaFactor::Totp.as_str(),
                            "recovery_codes_remaining": recovery_codes_remaining,
                        }),
                    ),
                    MfaVerification::Passkey => (
                        "Passkey verified as second factor at login",
                        json!({ "factor": "passkey" }),
                    ),
                };
                Row {
                    event_type: "mfa.verified",
                    decision: Info,
                    reason,
                    scope: Scope::user(user),
                    meta,
                }
            }
            Self::MfaFailed { user, failure } => {
                let (reason, meta) = match failure {
                    MfaFailure::LoginRefused {
                        reason,
                        attempts_remaining,
                        factor,
                    } => {
                        let mut meta = json!({
                            "flow": "login",
                            "challenge_attempts_remaining": attempts_remaining,
                        });
                        if factor == LoginFactor::Passkey {
                            meta["method"] = "passkey".into();
                        }
                        (reason, meta)
                    }
                    MfaFailure::LoginLockedOut => (
                        "MFA login blocked by temporary lockout",
                        json!({ "flow": "login", "locked_out": true }),
                    ),
                    MfaFailure::Enroll => (
                        "invalid TOTP code during enrollment confirmation",
                        json!({ "flow": "enroll" }),
                    ),
                    MfaFailure::Disable => (
                        "invalid MFA code while disabling 2FA",
                        json!({ "flow": "disable" }),
                    ),
                    MfaFailure::RegenerateCodes => (
                        "invalid MFA code while regenerating recovery codes",
                        json!({ "flow": "regenerate_recovery_codes" }),
                    ),
                };
                Row {
                    event_type: "mfa.failed",
                    decision: Deny,
                    reason,
                    scope: Scope::user(user),
                    meta,
                }
            }
            Self::MfaLockedOut {
                user,
                failed_attempts,
                locked_until,
            } => Row {
                event_type: "mfa.lockout",
                decision: Deny,
                reason: "TOTP/recovery verification temporarily locked after repeated failures",
                scope: Scope::user(user),
                meta: json!({ "failed_attempts": failed_attempts, "locked_until": locked_until }),
            },
            Self::MfaPolicyUpdated {
                user,
                require_strong_auth,
            } => Row {
                event_type: "mfa.policy_updated",
                decision: Info,
                reason: if require_strong_auth {
                    "password-only login disabled; strong auth required"
                } else {
                    "password-only login policy disabled"
                },
                scope: Scope::user(user),
                meta: json!({ "require_strong_auth": require_strong_auth }),
            },
            Self::RecoveryCodeUsed { user, spent_on } => {
                let (reason, meta) = match spent_on {
                    RecoveryCodeUse::Login {
                        recovery_codes_remaining,
                    } => (
                        "single-use MFA recovery code consumed at login",
                        json!({
                            "factor": MfaFactor::RecoveryCode.as_str(),
                            "recovery_codes_remaining": recovery_codes_remaining,
                        }),
                    ),
                    RecoveryCodeUse::DisableMfa => (
                        "single-use MFA recovery code consumed to disable 2FA",
                        json!({ "flow": "disable" }),
                    ),
                    RecoveryCodeUse::RegenerateCodes => (
                        "single-use MFA recovery code consumed to regenerate recovery codes",
                        json!({ "flow": "regenerate_recovery_codes" }),
                    ),
                };
                Row {
                    event_type: "mfa.recovery_code_used",
                    decision: Info,
                    reason,
                    scope: Scope::user(user),
                    meta,
                }
            }
            Self::RecoveryCodesRegenerated {
                user,
                recovery_codes_issued,
                verified_by,
            } => Row {
                event_type: "mfa.recovery_codes_regenerated",
                decision: Info,
                reason: "MFA recovery codes regenerated",
                scope: Scope::user(user),
                meta: json!({
                    "recovery_codes_issued": recovery_codes_issued,
                    "verified_by": verified_by.as_str(),
                }),
            },

            Self::InviteCreated { invite } => Row {
                event_type: "user.invite_created",
                decision: Info,
                reason: "user invite created",
                scope: Scope::user(&invite.created_by_user_id),
                meta: json!({
                    "invite_id": invite.id,
                    "role": invite.role.as_str(),
                    "expires_at": invite.expires_at,
                }),
            },
            Self::InviteDeleted { actor, invite } => Row {
                event_type: "user.invite_deleted",
                decision: Info,
                reason: "user invite deleted",
                scope: Scope::user(actor),
                meta: json!({ "invite_id": invite }),
            },
            Self::UserRegistered {
                user,
                vault,
                invite,
            } => Row {
                event_type: "user.registered",
                decision: Info,
                reason: "user registered via invite",
                scope: Scope::user(&user.id).vault(vault),
                meta: json!({
                    "invite_id": invite,
                    "username": user.username,
                    "role": user.role.as_str(),
                }),
            },
            Self::UserUpdated {
                actor,
                target,
                profile_changed,
                role_changed,
                disabled_changed,
            } => Row {
                event_type: "user.updated",
                decision: Info,
                reason: "user updated by an admin",
                scope: Scope::user(actor),
                meta: json!({
                    "user_id": target.id,
                    "username": target.username,
                    "profile_changed": profile_changed,
                    "role": target.role.as_str(),
                    "role_changed": role_changed,
                    "disabled": target.disabled_at.is_some(),
                    "disabled_changed": disabled_changed,
                }),
            },
            Self::AgentCreated { actor, agent } => Row {
                event_type: "agent.created",
                decision: Info,
                reason: "agent created",
                scope: Scope::user(actor),
                meta: json!({ "agent_id": agent.id, "slug": agent.slug }),
            },
            Self::AgentUpdated {
                actor,
                agent,
                disabled_changed,
            } => Row {
                event_type: "agent.updated",
                decision: Info,
                reason: "agent updated",
                scope: Scope::user(actor),
                meta: json!({
                    "agent_id": agent.id,
                    "slug": agent.slug,
                    "disabled": agent.disabled_at.is_some(),
                    "disabled_changed": disabled_changed,
                }),
            },
            Self::AgentDeleted { actor, agent } => Row {
                event_type: "agent.deleted",
                decision: Info,
                reason: "agent deleted",
                scope: Scope::user(actor),
                meta: json!({ "agent_id": agent.id, "slug": agent.slug }),
            },
            Self::AgentTokenCreated { actor, token } => Row {
                event_type: "agent.token_created",
                decision: Info,
                reason: "agent token minted",
                scope: Scope::user(actor),
                meta: token_meta(token),
            },
            Self::AgentTokenRevoked { actor, token } => Row {
                event_type: "agent.token_revoked",
                decision: Info,
                reason: "agent token revoked",
                scope: Scope::user(actor),
                meta: token_meta(token),
            },
            Self::BundleCreated {
                bundle,
                service_count,
            } => Row {
                event_type: "bundle.created",
                decision: Info,
                reason: "bundle created",
                scope: Scope::user(&bundle.owner_user_id),
                meta: json!({
                    "bundle_id": bundle.id,
                    "slug": bundle.slug,
                    "service_count": service_count,
                }),
            },
            Self::BundleUpdated {
                bundle,
                services_replaced,
            } => Row {
                event_type: "bundle.updated",
                decision: Info,
                reason: "bundle updated",
                scope: Scope::user(&bundle.owner_user_id),
                meta: json!({ "bundle_id": bundle.id, "services_replaced": services_replaced }),
            },
            Self::BundleDeleted { bundle } => Row {
                event_type: "bundle.deleted",
                decision: Info,
                reason: "bundle deleted",
                scope: Scope::user(&bundle.owner_user_id),
                meta: json!({ "bundle_id": bundle.id, "slug": bundle.slug }),
            },

            Self::VaultCreated {
                actor,
                vault,
                member_pq_wrapped,
            } => Row {
                event_type: "vault.created",
                decision: Info,
                reason: "vault created",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({
                    "slug": vault.slug,
                    "lock_policy": vault.lock_policy.as_str(),
                    "unmatched_host_policy": vault.unmatched_host_policy.as_str(),
                    "member_pq_wrapped": member_pq_wrapped,
                }),
            },
            Self::VaultUpdated { actor, vault } => Row {
                event_type: "vault.updated",
                decision: Info,
                reason: "vault settings updated",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({
                    "auto_lock_seconds": vault.auto_lock_seconds,
                    "unmatched_host_policy": vault.unmatched_host_policy.as_str(),
                }),
            },
            Self::VaultDeleted { actor, vault } => Row {
                event_type: "vault.deleted",
                decision: Info,
                reason: "vault deleted",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({ "slug": vault.slug }),
            },
            Self::VaultLocked { actor, vault } => Row {
                event_type: "vault.locked",
                decision: Info,
                reason: "vault locked by user",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({ "slug": vault.slug }),
            },
            Self::VaultUnlocked { actor, vault } => Row {
                event_type: VAULT_UNLOCKED,
                decision: Info,
                reason: "vault unlocked by user",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({ "slug": vault.slug, "lock_policy": vault.lock_policy.as_str() }),
            },
            Self::VaultUnlockFailed { actor, vault } => Row {
                event_type: VAULT_UNLOCK_FAILED,
                decision: Deny,
                reason: "vault unlock failed",
                scope: Scope::user(actor).vault(&vault.id),
                meta: json!({ "slug": vault.slug }),
            },
            Self::VaultUnlockedForApproval {
                by,
                vault,
                approval,
            } => Row {
                event_type: VAULT_UNLOCKED,
                decision: Info,
                reason: "vault unlocked with password during approval",
                scope: Scope::approver(by, vault, approval),
                meta: json!({ "approval_id": approval.id }),
            },
            Self::VaultUnlockFailedForApproval {
                by,
                vault,
                approval,
            } => Row {
                event_type: VAULT_UNLOCK_FAILED,
                decision: Deny,
                reason: "password unlock failed during approval",
                scope: Scope::approver(by, vault, approval),
                meta: json!({ "approval_id": approval.id }),
            },
            Self::VaultPanicLocked { actor, locked } => Row {
                event_type: "vault.panic_lock",
                decision: Info,
                reason: "panic lock",
                scope: Scope::user(actor),
                meta: json!({ "locked_vault_ids": locked }),
            },
            Self::VaultKeyRotated {
                actor,
                vault,
                kek_version,
                reencrypted_credentials,
                wrapper_count,
            } => Row {
                event_type: "vault.key_rotated",
                decision: Info,
                reason: "vault key rotated",
                scope: Scope::user(actor).vault(vault),
                meta: json!({
                    "kek_version": kek_version,
                    "reencrypted_credentials": reencrypted_credentials,
                    "wrapper_count": wrapper_count,
                }),
            },
            Self::RecoveryKitExported {
                actor,
                vault,
                generated_keypair,
            } => Row {
                event_type: RECOVERY_KIT_EXPORTED,
                decision: Info,
                reason: "hybrid ML-KEM-768 + X25519 recovery kit exported",
                scope: Scope::user(actor).vault(vault),
                meta: json!({
                    "suite_id": PQ_SUITE.as_str(),
                    "generated_keypair": generated_keypair,
                }),
            },
            Self::RecoveryKitExportedOffline {
                vault,
                generated_keypair,
            } => Row {
                event_type: RECOVERY_KIT_EXPORTED,
                decision: Info,
                reason: "hybrid ML-KEM-768 + X25519 recovery kit exported (CLI)",
                scope: Scope::cli(&vault.owner_user_id).vault(&vault.id),
                meta: json!({
                    "suite_id": PQ_SUITE.as_str(),
                    "generated_keypair": generated_keypair,
                }),
            },
            Self::VaultRecovered {
                vault,
                wrapper_kind,
                verified_credentials,
            } => Row {
                event_type: "vault.recovered",
                decision: Info,
                reason: "vault key restored from hybrid PQ recovery kit (CLI)",
                scope: Scope::cli(&vault.owner_user_id).vault(&vault.id),
                meta: json!({
                    "wrapper_kind": wrapper_kind.as_str(),
                    "verified_credentials": verified_credentials,
                }),
            },
            Self::VaultMemberAdded {
                actor,
                member,
                pq_wrapped,
            } => Row {
                event_type: "vault.member_added",
                decision: Info,
                reason: "vault member added",
                scope: Scope::user(actor).vault(&member.vault_id),
                meta: json!({
                    "user_id": member.user_id,
                    "role": member.role.as_str(),
                    "pq_wrapped": pq_wrapped,
                }),
            },
            Self::VaultMemberUpdated {
                actor,
                member,
                previous,
            } => Row {
                event_type: "vault.member_updated",
                decision: Info,
                reason: "vault member role changed",
                scope: Scope::user(actor).vault(&member.vault_id),
                meta: json!({
                    "user_id": member.user_id,
                    "from": previous.as_str(),
                    "role": member.role.as_str(),
                }),
            },
            Self::VaultMemberRemoved {
                actor,
                vault,
                member,
            } => Row {
                event_type: "vault.member_removed",
                decision: Info,
                reason: "vault member removed",
                scope: Scope::user(actor).vault(vault),
                meta: json!({ "user_id": member }),
            },

            Self::ServiceCreated {
                actor,
                service,
                ssh_ca_generated,
            } => Row {
                event_type: "service.created",
                decision: Info,
                reason: "service created",
                scope: Scope::user(actor).service(service),
                meta: json!({
                    "slug": service.slug,
                    "service_kind": service.service_kind.as_str(),
                    "auth_mode": service.auth_mode.as_str(),
                    "ssh_ca_generated": ssh_ca_generated,
                }),
            },
            Self::ServiceUpdated {
                actor,
                service,
                credentials_invalidated,
                proxy_config_updated,
                oauth_client_updated,
            } => Row {
                event_type: "service.updated",
                decision: Info,
                reason: if credentials_invalidated {
                    "service endpoint or OAuth client changed; bound credentials invalidated"
                } else {
                    "service updated"
                },
                scope: Scope::user(actor).service(service),
                meta: json!({
                    "enabled": service.enabled,
                    "credentials_invalidated": credentials_invalidated,
                    "proxy_config_updated": proxy_config_updated,
                    "oauth_client_updated": oauth_client_updated,
                }),
            },
            Self::ServiceDeleted { actor, service } => Row {
                event_type: "service.deleted",
                decision: Info,
                reason: "service deleted",
                scope: Scope::user(actor).service(service),
                meta: json!({ "slug": service.slug }),
            },
            Self::ServiceOAuthConnected {
                actor,
                service,
                credential,
                tools_discovered,
                via,
            } => Row {
                event_type: "service.oauth_connected",
                decision: Info,
                reason: match via {
                    OAuthCallback::PasteRedirect => "upstream OAuth 2.1 connected (paste redirect)",
                    OAuthCallback::Server => "upstream OAuth 2.1 connected (server callback)",
                },
                scope: Scope::user(actor).service(service),
                meta: json!({ "credential_id": credential, "tools_discovered": tools_discovered }),
            },
            Self::ServiceToolsSynced {
                actor,
                service,
                tool_count,
                changes,
            } => Row {
                event_type: "service.tools_synced",
                decision: Info,
                reason: "upstream tool catalog synced",
                scope: Scope::user(actor).service(service),
                meta: json!({ "tool_count": tool_count, "changes": changes.meta() }),
            },
            Self::CredentialRotated {
                actor,
                service,
                rotated,
            } => {
                let name = |rotated: &RotatedCredential| match rotated {
                    RotatedCredential::StaticSecret => "static_secret",
                    RotatedCredential::GenericLogin => "generic_login",
                    RotatedCredential::SshCa => "ssh_ca",
                };
                let rotated: Vec<_> = rotated.iter().map(name).collect();
                Row {
                    event_type: "credential.rotated",
                    decision: Info,
                    reason: "service credential rotated",
                    scope: Scope::user(actor).service(service),
                    meta: json!({ "rotated": rotated }),
                }
            }
            Self::GrantCreated {
                grant,
                vault,
                cross_user,
                rules,
            } => {
                let mut meta = grant_meta(grant);
                meta["cross_user"] = cross_user.into();
                meta["rule_count"] = rules.len().into();
                meta["rules"] = rules_meta(rules);
                Row {
                    event_type: "grant.created",
                    decision: Info,
                    reason: "grant created",
                    scope: Scope::grant(&grant.granted_by_user_id, grant, Some(vault)),
                    meta,
                }
            }
            Self::GrantEdited {
                actor,
                edit,
                before,
                after,
                vault,
                new_rules,
            } => {
                let mut meta = grant_meta(after);
                if let Some(rules) = new_rules {
                    meta["rules"] = rules_meta(rules);
                }
                Row {
                    event_type: match edit {
                        GrantEdit::Settings => "grant.updated",
                        GrantEdit::Rules => "grant.rules_replaced",
                    },
                    decision: Info,
                    reason: match (before.revoked_at, after.revoked_at) {
                        (None, Some(_)) => "grant revoked",
                        (Some(_), None) => "grant restored",
                        _ if new_rules.is_some() => "policy rules replaced",
                        _ => "grant updated",
                    },
                    scope: Scope::grant(actor, after, Some(vault)),
                    meta,
                }
            }
            Self::GrantDeleted {
                actor,
                grant,
                vault,
            } => Row {
                event_type: "grant.deleted",
                decision: Info,
                reason: "grant deleted",
                scope: Scope::grant(actor, grant, vault),
                meta: json!({ "grant_id": grant.id }),
            },

            Self::ChannelCreated {
                channel,
                target,
                allow_quick_actions,
                allowed_cidrs,
                allow_loopback,
            } => Row {
                event_type: "notification.channel_created",
                decision: Info,
                reason: "notification channel created",
                scope: Scope::user(&channel.user_id),
                meta: json!({
                    "channel_id": channel.id,
                    "kind": channel.kind.as_str(),
                    "target": target.as_str(),
                    "allow_quick_actions": allow_quick_actions,
                    "allowed_cidrs": allowed_cidrs.iter().map(IpNet::to_string).collect::<Vec<_>>(),
                    "allow_loopback": allow_loopback,
                }),
            },
            Self::ChannelUpdated {
                channel,
                target,
                allow_quick_actions,
                allowed_cidrs,
                allow_loopback,
                secret_updated,
            } => Row {
                event_type: "notification.channel_updated",
                decision: Info,
                reason: "notification channel updated",
                scope: Scope::user(&channel.user_id),
                meta: json!({
                    "channel_id": channel.id,
                    "kind": channel.kind.as_str(),
                    "enabled": channel.enabled,
                    "target": target.as_str(),
                    "allow_quick_actions": allow_quick_actions,
                    "allowed_cidrs": allowed_cidrs.iter().map(IpNet::to_string).collect::<Vec<_>>(),
                    "allow_loopback": allow_loopback,
                    "secret_updated": secret_updated,
                }),
            },
            Self::ChannelDeleted { channel } => Row {
                event_type: "notification.channel_deleted",
                decision: Info,
                reason: "notification channel deleted",
                scope: Scope::user(&channel.user_id),
                meta: json!({ "channel_id": channel.id }),
            },
            Self::ChannelDeliveryFailed {
                recipient,
                channel,
                approval,
                failure,
            } => Row {
                event_type: "notification.delivery_failed",
                decision: Error,
                reason: "approval alert delivery failed",
                scope: Scope {
                    owner: Some(recipient),
                    ..Scope::unknown(ActorKind::System)
                },
                meta: json!({
                    "channel_id": channel,
                    "approval_id": approval,
                    "detail": failure.to_string(),
                }),
            },

            Self::InboundClientRegistered { client } => Row {
                event_type: "oauth.inbound_client_registered",
                decision: Info,
                reason: "inbound OAuth client registered",
                scope: Scope::unknown(ActorKind::System),
                meta: json!({
                    "client_id": safe_client_id(&client.client_id),
                    "client_name": safe_text(&client.client_name),
                }),
            },
            Self::InboundClientAuthorized { code, client_kind } => Row {
                event_type: "oauth.inbound_authorized",
                decision: Info,
                reason: "inbound OAuth client authorized for Agent",
                scope: Scope::user(&code.user_id),
                meta: json!({
                    "client_id": safe_client_id(&code.client_id),
                    "client_name": safe_text(&code.client_name),
                    "client_kind": client_kind.as_str(),
                    "agent_id": code.agent_id,
                }),
            },
            Self::InboundTokenIssued { code, token } => {
                let mut meta = token_meta(token);
                meta["client_id"] = safe_client_id(&code.client_id).into();
                Row {
                    event_type: "oauth.inbound_token_issued",
                    decision: Info,
                    reason: "inbound OAuth Agent token issued",
                    scope: Scope::user(&code.user_id),
                    meta,
                }
            }

            Self::ApprovalRequested { target, approval } => {
                let mut meta = json!({
                    "approval_id": approval.id,
                    "grant_id": approval.grant_id,
                    "call_hash": hex(&approval.call_hash),
                    "expires_at": approval.expires_at,
                });
                if approval.approval_mode != ApprovalMode::Any {
                    meta["approval_mode"] = approval.approval_mode.as_str().into();
                }
                Row {
                    event_type: "approval.requested",
                    decision: Ask,
                    reason: "approval required",
                    scope: Scope::call(target).capability(rescrub_capability(&approval.capability)),
                    meta,
                }
            }
            Self::ApprovalArgsTooLarge {
                target,
                capability,
                grant,
                limit,
            } => Row {
                event_type: "approval.args_too_large",
                decision: Deny,
                reason: "arguments are too large for approval",
                scope: Scope::call(target).capability(capability.get().as_str()),
                meta: json!({ "grant_id": grant, "limit": limit.to_string() }),
            },
            Self::ApprovalCooldownBlocked {
                target,
                capability,
                denied,
                cooldown_until,
            } => Row {
                event_type: "approval.cooldown_blocked",
                decision: Deny,
                reason: "identical call denied during cooldown",
                scope: Scope::call(target).capability(capability.get().as_str()),
                meta: json!({
                    "grant_id": denied.grant_id,
                    "denied_approval_id": denied.id,
                    "call_hash": hex(&denied.call_hash),
                    "cooldown_until": cooldown_until,
                }),
            },
            Self::ApprovalRateLimited {
                target,
                capability,
                grant,
                pending,
            } => Row {
                event_type: "approval.rate_limited",
                decision: Deny,
                reason: "too many pending approval requests for grant",
                scope: Scope::call(target).capability(capability.get().as_str()),
                meta: json!({
                    "grant_id": grant.id,
                    "pending": pending,
                    "max_pending_approvals": grant.max_pending_approvals,
                }),
            },
            Self::ApprovalDecided {
                by,
                vault,
                approval,
                approved,
                vault_unlocked,
                via,
            } => {
                let (decision, reason, status) = match approved {
                    Some(_) => (
                        Allow,
                        "approved by vault approver",
                        ApprovalStatus::Approved,
                    ),
                    None => (Deny, "denied by vault approver", ApprovalStatus::Denied),
                };
                Row {
                    event_type: "approval.decided",
                    decision,
                    reason,
                    scope: Scope::approver(by, vault, approval),
                    meta: json!({
                        "approval_id": approval.id,
                        "grant_id": approval.grant_id,
                        "status": status.as_str(),
                        "decision_scope": approved.map(|(scope, _)| scope.as_str()),
                        "lease_id": approved.map(|(_, lease)| lease),
                        "vault_unlocked": vault_unlocked,
                        "via": via.as_str(),
                    }),
                }
            }
            Self::QuickDecisionDenied { token, reason } => Row {
                event_type: "approval.quick_decide_denied",
                decision: Deny,
                reason,
                scope: token.map_or(Scope::unknown(ActorKind::User), |token| {
                    Scope::user(&token.user_id)
                }),
                meta: json!({
                    "via": DecisionVia::QuickAction.as_str(),
                    "approval_id": token.map(|token| &token.approval_request_id),
                    "action": token.map(|token| token.action.as_str()),
                }),
            },

            Self::CapabilityDecided {
                kind,
                target,
                credential,
                outcome,
                record,
            } => {
                let (decision, reason) = match outcome {
                    CallOutcome::Allowed => (Allow, "Policy allowed"),
                    CallOutcome::Pending => (Ask, "Approval pending"),
                    CallOutcome::Denied(reason) => (Deny, reason),
                };
                Row {
                    event_type: kind.event_type(),
                    decision,
                    reason,
                    scope: Scope::call(target)
                        .credential(credential)
                        .capability(record.capability.get().as_str()),
                    meta: record.metadata(),
                }
            }
            Self::CallTokenDenied {
                target,
                credential,
                reason,
                record,
            } => Row {
                event_type: AUTH_DENIED,
                decision: Deny,
                reason,
                scope: Scope::call(target)
                    .credential(credential)
                    .capability(record.capability.get().as_str()),
                meta: record.metadata(),
            },
            Self::CheckoutRefused {
                target,
                code,
                record,
            } => {
                let mut meta = record.metadata();
                // The Agent's own words, which can contain Credential material.
                meta["reason"] = "[REDACTED]".into();
                Row {
                    event_type: CHECKOUT,
                    decision: Deny,
                    reason: code,
                    scope: Scope::call(target).capability(record.capability.get().as_str()),
                    meta,
                }
            }
            Self::McpToolsListed { target, credential } => Row {
                event_type: "mcp.tools_list",
                decision: Allow,
                reason: "Filtered tool catalog",
                scope: Scope::call(target).credential(credential),
                meta: json!({}),
            },
            Self::McpResourcesListed {
                target,
                credential,
                templates,
                supported,
            } => Row {
                event_type: "mcp.resources_list",
                decision: Allow,
                reason: if supported {
                    "Resource catalog forwarded"
                } else {
                    "Upstream has no resources"
                },
                scope: Scope::call(target).credential(credential),
                meta: json!({
                    "method": if templates { "resources/templates/list" } else { "resources/list" },
                }),
            },
            Self::McpPromptsListed {
                target,
                credential,
                supported,
            } => Row {
                event_type: "mcp.prompts_list",
                decision: Allow,
                reason: if supported {
                    "Prompt catalog forwarded"
                } else {
                    "Upstream has no prompts"
                },
                scope: Scope::call(target).credential(credential),
                meta: json!({ "method": "prompts/list" }),
            },
            Self::McpServiceDisabled { target } => Row {
                event_type: "mcp.service_disabled",
                decision: Deny,
                reason: "Service is disabled",
                scope: Scope::call(target),
                meta: json!({ "code": "service_disabled" }),
            },
            Self::BundleToolsListed {
                agent,
                token,
                bundle,
                tool_count,
            } => Row {
                event_type: "mcp.bundle_tools_list",
                decision: Allow,
                reason: "Filtered Bundle tool catalog",
                scope: Scope::agent(agent, &bundle.owner_user_id).token(token),
                meta: json!({ "bundle_id": bundle.id, "tool_count": tool_count }),
            },
            Self::BundleCallDenied {
                agent,
                token,
                bundle,
                reason,
            } => Row {
                event_type: "mcp.bundle_tool_call",
                decision: Deny,
                reason,
                scope: Scope::agent(agent, &bundle.owner_user_id).token(token),
                meta: json!({ "bundle_id": bundle.id }),
            },
            Self::HttpProxyCalled {
                target,
                request,
                credential,
                outcome,
            } => {
                let (decision, reason) = brokered(outcome);
                Row {
                    event_type: HTTP_PROXY_CALL,
                    decision,
                    reason,
                    scope: Scope::call(target)
                        .credential(credential)
                        .capability(HTTP_PROXY),
                    meta: request.metadata(),
                }
            }
            Self::HttpProxyServiceDisabled { target, request } => {
                let mut meta = request.metadata();
                meta["code"] = "service_disabled".into();
                Row {
                    event_type: HTTP_PROXY_CALL,
                    decision: Deny,
                    reason: "forbidden",
                    scope: Scope::call(target).capability(HTTP_PROXY),
                    meta,
                }
            }
            Self::HttpProxyPassedThrough {
                agent,
                token,
                vault,
                request,
            } => {
                let (decision, reason) = brokered(Ok(()));
                Row {
                    event_type: "http.proxy_passthrough",
                    decision,
                    reason,
                    scope: Scope::agent(agent, &vault.owner_user_id)
                        .token(token)
                        .vault(&vault.id)
                        .capability(HTTP_PROXY),
                    meta: request.metadata(),
                }
            }
            Self::SshCertSigned {
                target,
                credential,
                principals,
                ttl_seconds,
                serial,
            } => {
                let (decision, reason) = brokered(serial.map(|_| ()));
                let mode = target.service.audit_redaction_mode;
                let mut meta = scrub_ssh_request(principals, ttl_seconds, mode);
                meta["serial"] = serial.ok().into();
                Row {
                    event_type: "ssh.cert_signed",
                    decision,
                    reason,
                    scope: Scope::call(target)
                        .credential(credential)
                        .capability("ssh:sign"),
                    meta,
                }
            }
        }
    }
}

/// Shows what would be stored. The borrowed objects can hold hashes and sealed Credentials.
impl fmt::Debug for AuditRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let row = self.row();
        f.debug_struct("AuditRecord")
            .field("event_type", &row.event_type)
            .field("decision", &row.decision)
            .field("reason", &row.reason)
            .field("actor_id", &row.scope.actor_id)
            .field("agent_token_id", &row.scope.token_id)
            .field("agent_token_prefix", &row.scope.token_prefix)
            .field("agent_token_label", &row.scope.token_label)
            .field("meta", &row.meta)
            .finish_non_exhaustive()
    }
}

/// An Audit Event but for its ID and time.
struct Row<'a> {
    event_type: &'static str,
    decision: AuditDecision,
    reason: &'static str,
    scope: Scope<'a>,
    meta: Value,
}

/// Who did something, whose it is, and what it was done to.
struct Scope<'a> {
    actor_kind: ActorKind,
    actor_id: Option<&'a str>,
    token_id: Option<&'a AgentTokenId>,
    token_prefix: Option<String>,
    token_label: Option<String>,
    /// Sees the event in their audit log.
    owner: Option<&'a UserId>,
    vault: Option<&'a VaultId>,
    service: Option<&'a ServiceId>,
    credential: Option<&'a CredentialId>,
    capability: Option<Cow<'a, str>>,
}

impl<'a> Scope<'a> {
    /// Nobody in particular, such as whoever guessed a password.
    fn unknown(actor_kind: ActorKind) -> Self {
        Self {
            actor_kind,
            actor_id: None,
            token_id: None,
            token_prefix: None,
            token_label: None,
            owner: None,
            vault: None,
            service: None,
            credential: None,
            capability: None,
        }
    }

    fn user(id: &'a UserId) -> Self {
        Self {
            actor_id: Some(id.as_str()),
            owner: Some(id),
            ..Self::unknown(ActorKind::User)
        }
    }

    /// Whoever runs `mast` on the server itself.
    fn cli(owner: &'a UserId) -> Self {
        Self {
            actor_id: Some("mast-cli"),
            owner: Some(owner),
            ..Self::unknown(ActorKind::System)
        }
    }

    fn agent(id: &'a AgentId, owner: &'a UserId) -> Self {
        Self {
            actor_id: Some(id.as_str()),
            owner: Some(owner),
            ..Self::unknown(ActorKind::Agent)
        }
    }

    fn call(target: CallTarget<'a>) -> Self {
        Self {
            service: Some(&target.service.id),
            ..Self::agent(&target.agent.id, &target.vault.owner_user_id)
                .token(target.token)
                .vault(&target.vault.id)
        }
    }

    fn token(self, token: Option<&'a AgentTokenAttribution>) -> Self {
        let Some(token) = token else {
            return self;
        };
        Self {
            token_id: Some(&token.token_id),
            token_prefix: sanitize_token_prefix(&token.token_prefix),
            token_label: sanitize_token_label(&token.token_label),
            ..self
        }
    }

    /// The owner of the Vault sees who decided, if it was another member.
    fn approver(by: &'a UserId, vault: &'a Vault, approval: &'a ApprovalRequest) -> Self {
        Self {
            owner: Some(&vault.owner_user_id),
            service: Some(&approval.service_id),
            ..Self::user(by)
                .vault(&vault.id)
                .capability(rescrub_capability(&approval.capability))
        }
    }

    fn grant(actor: &'a UserId, grant: &'a Grant, vault: Option<&'a VaultId>) -> Self {
        Self {
            vault,
            service: Some(&grant.service_id),
            ..Self::user(actor)
        }
    }

    fn vault(self, id: &'a VaultId) -> Self {
        Self {
            vault: Some(id),
            ..self
        }
    }

    fn service(self, service: &'a Service) -> Self {
        Self {
            service: Some(&service.id),
            ..self.vault(&service.vault_id)
        }
    }

    fn credential(self, credential: Option<&'a CredentialId>) -> Self {
        Self { credential, ..self }
    }

    /// `capability` must be safe to keep.
    fn capability(self, capability: impl Into<Cow<'a, str>>) -> Self {
        Self {
            capability: Some(capability.into()),
            ..self
        }
    }
}

fn brokered(outcome: Result<(), &'static str>) -> (AuditDecision, &'static str) {
    match outcome {
        Ok(()) => (Allow, "allowed"),
        Err(code) => (Deny, code),
    }
}

/// The prefix is what the User is shown to tell tokens apart.
fn token_meta(token: &AgentToken) -> Value {
    json!({
        "agent_id": token.agent_id,
        "token_id": token.id,
        "token_prefix": token.token_prefix,
    })
}

fn grant_meta(grant: &Grant) -> Value {
    json!({
        "grant_id": grant.id,
        "agent_id": grant.agent_id,
        "unknown_tool_action": grant.unknown_tool_action.as_str(),
        "max_pending_approvals": grant.max_pending_approvals,
        "deny_cooldown_seconds": grant.deny_cooldown_seconds,
        "revoked": grant.revoked_at.is_some(),
    })
}

/// Capabilities in their safe form, and no constraints: Users write argument values into them.
fn rules_meta(rules: &[PolicyRule]) -> Value {
    rules
        .iter()
        .map(|rule| {
            let mut entry = json!({
                "capability": safe_rule_capability(&rule.capability),
                "effect": rule.effect.as_str(),
            });
            if rule.approval_mode != ApprovalMode::Any {
                entry["approval_mode"] = rule.approval_mode.as_str().into();
            }
            entry
        })
        .collect()
}

impl AuditCheckpoint {
    /// Check the live archive marker independently of its position in the hash chain.
    pub fn matches_archive_event(&self, event: &AuditEvent) -> bool {
        if event.event_type != "audit.archived"
            || event.actor_kind != ActorKind::System
            || event.decision != Info
            || event.occurred_at != self.archived_at
            || !(1..=self.seq).contains(&self.archived_count)
        {
            return false;
        }
        let Ok(meta) = serde_json::from_str::<Value>(&event.sanitized_meta_json) else {
            return false;
        };
        meta == json!({
            "from_seq": self.seq - self.archived_count + 1,
            "to_seq": self.seq,
            "archived_count": self.archived_count,
            "checkpoint_hash_hex": hex(&self.event_hash),
            "archive_sha256_hex": hex(&self.archive_sha256),
        })
    }

    /// Render the live Audit Event for a validated archive range.
    pub fn archived_event(&self, from_seq: i64) -> NewAuditEvent {
        AuditRecord::AuditArchived {
            from_seq,
            to_seq: self.seq,
            archived_count: self.archived_count,
            checkpoint_hash_hex: &hex(&self.event_hash),
            archive_sha256_hex: &hex(&self.archive_sha256),
        }
        .at(self.archived_at)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
