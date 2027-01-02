//! Shared application state: store, keyring, Credential slots, upstream OAuth, JIT coordinator,
//! MCP gateway, WebAuthn relying party, and short-lived WebAuthn challenges.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use mast_access::credential::CredentialSlots;
use mast_access::vault::VaultUnlocker;
use mast_broker::{GenericSecretBroker, HttpBroker, HttpOAuthTokenProvider, MitmCa, SshCaBroker};
use mast_core::*;
use mast_crypto::{AuditSigningKey, Key256, VaultKeyRing};
use mast_egress::EgressClientPool;
use mast_jit::{HttpNotificationDispatcher, JitConfig, JitCoordinator, NotificationDispatcher};
use mast_mcp::{BundleGateway, McpGateway, OAuthConnections, UpstreamOAuthClient};
use mast_store::{
    ApprovalActionTokenRepo, ApprovalRepo, AuditRepo, InboundOAuthRepo, OAuthFlowRepo, SqliteStore,
    UserRepo, VaultRepo,
};
use serde::{Deserialize, Deserializer};
use url::Url;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::cimd::CimdFetcher;
use crate::cli_login::{CliLogins, DEFAULT_CLI_LOGIN_TTL};
use crate::vault_keys;

/// Management-plane step-up window (vault/grant/credential changes).
pub const DEFAULT_STEP_UP_WINDOW_MS: i64 = 300_000;
/// JIT approval step-up window (architecture §4.1: "e.g., 60s for JIT approvals").
pub const DEFAULT_JIT_STEP_UP_WINDOW_MS: i64 = 60_000;
/// Browser session lifetime (`--session-ttl-hours`): 7 days.
pub const DEFAULT_SESSION_TTL_HOURS: i64 = 168;
/// Idle-read timeout for proxied upstream HTTP requests (`--proxy-timeout-secs`).
pub const DEFAULT_PROXY_TIMEOUT_SECS: u64 = 120;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// Global cap on outstanding in-memory WebAuthn or MFA login challenges.
const MAX_PENDING_CHALLENGES: usize = 1024;
/// Per-User cap on outstanding in-memory WebAuthn or MFA login challenges.
const MAX_CHALLENGES_PER_USER: usize = 16;
/// Pending OIDC login (`state` → nonce + PKCE verifier) lifetime.
pub const OIDC_STATE_TTL: Duration = Duration::from_secs(300);
/// Evaluating a policy against a tool catalog is bounded, but any Vault member may ask for it,
/// so only a few run at once and never on the async workers.
pub const MAX_CONCURRENT_EVALUATIONS: usize = 4;

/// Room for several CLIs behind one address, each polling every two seconds.
const CLI_POLLS_PER_MINUTE: usize = 240;
/// Addresses whose CLI login attempts are tracked at once.
const MAX_CLI_CLIENTS: usize = 4096;
const MAX_CONCURRENT_KDFS: usize = 4;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// An optional external OIDC identity provider for human SSO (architecture §9).
///
/// Loaded from `--oidc-config` JSON. `client_secret` is zeroized on drop and never
/// printed by `Debug`.
#[derive(Clone, Debug, Deserialize)]
pub struct OidcProviderConfig {
    pub id: String,
    pub display_name: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub client_id: String,
    #[serde(default, deserialize_with = "deserialize_optional_secret")]
    pub client_secret: Option<SecretString>,
    #[serde(default = "OidcProviderConfig::default_scopes")]
    pub scopes: Vec<String>,
    /// Permit plain-HTTP loopback endpoints (local testing only). HTTPS otherwise.
    #[serde(default)]
    pub allow_loopback_http: bool,
    /// Explicitly opt in to first-login auto-linking by verified OIDC email against
    /// existing local accounts. Defaults to `false` (require pre-linked `oidc_identities`).
    #[serde(default)]
    pub allow_email_linking: bool,
}

fn deserialize_optional_secret<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SecretString>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?
        .filter(|value| !value.is_empty())
        .map(SecretString::new))
}

impl OidcProviderConfig {
    pub fn default_scopes() -> Vec<String> {
        vec!["openid".into(), "profile".into(), "email".into()]
    }
}

/// A pending OIDC authorization request, keyed by its random `state`.
pub struct PendingOidcState {
    pub provider_id: String,
    pub nonce: String,
    pub browser_token: String,
    pub code_verifier: SecretString,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct ServerConfig {
    /// Externally visible origin, e.g. `https://mast.example.com` or `http://127.0.0.1:8443`.
    pub public_base_url: String,
    /// Inline JIT hold window before returning a `pending_approval` ticket.
    pub jit_hold: Duration,
    /// Pending `ApprovalRequest` lifetime before expiring (`DEFAULT_REQUEST_TTL`).
    pub jit_request_ttl: Duration,
    pub step_up_window_ms: i64,
    pub jit_step_up_window_ms: i64,
    pub session_ttl_ms: i64,
    /// How long a `mast login --browser` may wait for approval and pickup.
    pub cli_login_ttl: Duration,
    /// Idle-read timeout for proxied upstream HTTP requests and streams.
    pub proxy_timeout: Duration,
    /// Root CA of the optional HTTPS CONNECT MITM listener (`--proxy-bind`).
    pub mitm_ca: Option<Arc<MitmCa>>,
    /// Optional OIDC SSO providers (`--oidc-config`).
    pub oidc_providers: Vec<OidcProviderConfig>,
    /// Fetches the metadata documents of inbound OAuth clients. Only tests replace it.
    pub cimd: CimdFetcher,
    /// What `POST /api/v1/auth/setup` has to present to create the first User. `None` lets
    /// anyone who reaches an uninitialized server do that. [`AppState::new`] refuses a blank one,
    /// and one with whitespace around it, which the Web UI would strip.
    pub setup_token: Option<SecretString>,
    /// Persistent hybrid `Ed25519 + ML-DSA-65` signing keypair for Audit Log checkpoints
    /// (`mast-audit-signing.key`, stored outside SQLite). Generated ephemerally when omitted in tests.
    pub audit_signing_key: Option<Arc<AuditSigningKey>>,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("public_base_url", &self.public_base_url)
            .field("jit_hold", &self.jit_hold)
            .field("jit_request_ttl", &self.jit_request_ttl)
            .field("step_up_window_ms", &self.step_up_window_ms)
            .field("jit_step_up_window_ms", &self.jit_step_up_window_ms)
            .field("session_ttl_ms", &self.session_ttl_ms)
            .field("cli_login_ttl", &self.cli_login_ttl)
            .field("proxy_timeout", &self.proxy_timeout)
            .field("mitm_ca", &self.mitm_ca.is_some())
            .field("oidc_providers", &self.oidc_providers)
            .field("setup_token", &self.setup_token.is_some())
            .field(
                "audit_signing_key",
                &self.audit_signing_key.as_ref().map(|k| k.key_id()),
            )
            .finish()
    }
}

impl ServerConfig {
    pub fn new(public_base_url: impl Into<String>) -> Self {
        Self {
            public_base_url: public_base_url.into().trim_end_matches('/').to_owned(),
            jit_hold: mast_jit::DEFAULT_HOLD_WINDOW,
            jit_request_ttl: mast_jit::DEFAULT_REQUEST_TTL,
            step_up_window_ms: DEFAULT_STEP_UP_WINDOW_MS,
            jit_step_up_window_ms: DEFAULT_JIT_STEP_UP_WINDOW_MS,
            session_ttl_ms: DEFAULT_SESSION_TTL_HOURS * 3_600_000,
            cli_login_ttl: DEFAULT_CLI_LOGIN_TTL,
            proxy_timeout: Duration::from_secs(DEFAULT_PROXY_TIMEOUT_SECS),
            mitm_ca: None,
            oidc_providers: Vec::new(),
            cimd: CimdFetcher::default(),
            setup_token: None,
            audit_signing_key: None,
        }
    }
}

pub enum ChallengeKind {
    Registration {
        user_id: UserId,
        label: String,
        state: PasskeyRegistration,
    },
    Login {
        user_id: UserId,
        state: PasskeyAuthentication,
        /// The rows `state` was made from, which is what an assertion is verified against.
        passkeys: Vec<UserPasskey>,
    },
    StepUp {
        user_id: UserId,
        session_id: SessionId,
        state: PasskeyAuthentication,
    },
    MfaPasskey {
        mfa_challenge_id: String,
        user_id: UserId,
        state: PasskeyAuthentication,
        /// As for `Login`.
        passkeys: Vec<UserPasskey>,
    },
    ApprovalProof {
        user_id: UserId,
        session_id: SessionId,
        approval_id: ApprovalRequestId,
        challenge: mast_jit::ApprovalProofChallenge,
        expected_challenge: [u8; 32],
        passkeys: Vec<UserPasskey>,
    },
}

impl ChallengeKind {
    fn user_id(&self) -> &UserId {
        match self {
            Self::Registration { user_id, .. }
            | Self::Login { user_id, .. }
            | Self::StepUp { user_id, .. }
            | Self::MfaPasskey { user_id, .. }
            | Self::ApprovalProof { user_id, .. } => user_id,
        }
    }
}

/// WebAuthn needs a registrable domain as RP ID. Browsers (and webauthn-rs) reject IP
/// literals, so loopback-IP deployments use RP ID `localhost` on the same port/scheme.
///
/// Also returns `public` as a browser must open it for Passkeys to work.
fn build_webauthn(public: &Url) -> MastResult<(Webauthn, String, Vec<String>, Url)> {
    let mut allowed = vec![public.origin().ascii_serialization()];
    let loopback = match public.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    let (rp_origin, browser_url) = if matches!(public.host(), Some(url::Host::Domain(_))) {
        (public.clone(), public.clone())
    } else if loopback {
        let alias = localhost_alias(public, &mut allowed)?;
        (alias.clone(), alias)
    } else {
        tracing::warn!("public_base_url host is an IP address; Passkeys require a DNS name");
        (localhost_alias(public, &mut Vec::new())?, public.clone())
    };
    let rp_id = rp_origin
        .domain()
        .ok_or_else(|| MastError::Validation("public_base_url needs a host".into()))?
        .to_owned();
    let webauthn = WebauthnBuilder::new(&rp_id, &rp_origin)
        .and_then(|b| b.rp_name("MAST").build())
        .map_err(|e| MastError::Validation(format!("WebAuthn configuration failed: {e}")))?;
    Ok((webauthn, rp_id, allowed, browser_url))
}

fn localhost_alias(public: &Url, allowed: &mut Vec<String>) -> MastResult<Url> {
    let mut alias = public.clone();
    alias
        .set_host(Some("localhost"))
        .map_err(|_| MastError::Validation("invalid public_base_url".into()))?;
    allowed.push(alias.origin().ascii_serialization());
    Ok(alias)
}

pub struct PendingWebAuthnChallenge {
    pub kind: ChallengeKind,
    pub expires_at: Instant,
}

/// A short-lived MFA challenge issued after a valid password login for a User with 2FA enabled.
/// Single-use on success, burned after `MAX_MFA_CHALLENGE_ATTEMPTS` failed attempts.
pub const MAX_MFA_CHALLENGE_ATTEMPTS: u8 = 5;

pub struct PendingMfaChallenge {
    pub user_id: UserId,
    pub expected_password_hash: String,
    pub attempts: u8,
    pub in_flight: bool,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaChallengeBeginError {
    NotFound,
    Busy,
}

/// Exclusive in-flight lease on a pending MFA challenge. Serializes concurrent verification
/// requests for the same challenge and automatically releases `in_flight` on drop/error
/// without burning an attempt.
pub struct MfaChallengeLease {
    state: AppState,
    id: String,
    user_id: UserId,
    expected_password_hash: String,
    settled: bool,
}

impl MfaChallengeLease {
    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn expected_password_hash(&self) -> &str {
        &self.expected_password_hash
    }

    /// Records a failed verification attempt and returns remaining attempts (0 means burned).
    pub fn fail(mut self) -> u8 {
        self.settled = true;
        let now = Instant::now();
        let mut challenges = self.state.mfa_challenges_write();
        if let Some(challenge) = challenges.get_mut(&self.id) {
            challenge.in_flight = false;
            challenge.attempts = challenge.attempts.saturating_add(1);
            if challenge.attempts >= MAX_MFA_CHALLENGE_ATTEMPTS || challenge.expires_at <= now {
                challenges.remove(&self.id);
                return 0;
            }
            return MAX_MFA_CHALLENGE_ATTEMPTS.saturating_sub(challenge.attempts);
        }
        0
    }

    /// Atomically removes the challenge if it has not expired.
    pub fn consume(mut self) -> Option<(UserId, String)> {
        self.settled = true;
        let now = Instant::now();
        self.state
            .mfa_challenges_write()
            .remove(&self.id)
            .filter(|c| c.expires_at > now && c.attempts < MAX_MFA_CHALLENGE_ATTEMPTS)
            .map(|c| (c.user_id, c.expected_password_hash))
    }
}

impl Drop for MfaChallengeLease {
    fn drop(&mut self) {
        if !self.settled
            && let Some(challenge) = self.state.mfa_challenges_write().get_mut(&self.id)
        {
            challenge.in_flight = false;
        }
    }
}

/// Validates that a challenge ID matches the 43-char base64url shape of `generate_session_token()`.
pub fn is_valid_challenge_id_shape(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Lets the HTTP broker inject auto-refreshed upstream OAuth 2.1 access tokens for
/// `http_upstream` Services with `auth_mode: "oauth21"`, reusing the MCP gateway's
/// token store and refresh logic.
pub struct GatewayOAuthProvider(pub Arc<McpGateway<SqliteStore>>);

#[async_trait::async_trait]
impl HttpOAuthTokenProvider for GatewayOAuthProvider {
    async fn bearer_token_for_service(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<(CredentialId, zeroize::Zeroizing<String>)> {
        self.0.bearer_token_for_service(service, now_ms).await
    }
}

/// Sliding-window in-memory rate limiter for password auth & step-up attempts.
pub struct AuthRateLimiter {
    window_ms: i64,
    max_attempts: usize,
    max_keys: usize,
    buckets: std::sync::Mutex<HashMap<String, Vec<i64>>>,
}

impl AuthRateLimiter {
    pub fn new(window_ms: i64, max_attempts: usize) -> Self {
        Self {
            window_ms,
            max_attempts,
            max_keys: usize::MAX,
            buckets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Tracks at most `max_keys` keys, for keys that unauthenticated clients choose. While all
    /// are in use, new ones are refused and existing ones keep their quota.
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Returns `Ok(())` and records the attempt if within limit; `Err(RateLimited)` otherwise.
    pub fn check_and_record(&self, key: &str, now: i64) -> MastResult<()> {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now - self.window_ms;
        let limited = || {
            MastError::RateLimited(
                "Too many authentication attempts; please wait and try again".into(),
            )
        };
        if map.len() >= self.max_keys && !map.contains_key(key) {
            Self::drop_expired(&mut map, cutoff);
            if map.len() >= self.max_keys {
                return Err(limited());
            }
        }
        let entries = map.entry(key.to_owned()).or_default();
        entries.retain(|ts| *ts > cutoff);
        if entries.len() >= self.max_attempts {
            return Err(limited());
        }
        entries.push(now);
        Ok(())
    }

    pub fn sweep(&self, now: i64) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        Self::drop_expired(&mut map, now - self.window_ms);
    }

    fn drop_expired(map: &mut HashMap<String, Vec<i64>>, cutoff: i64) {
        map.retain(|_, v| {
            v.retain(|ts| *ts > cutoff);
            !v.is_empty()
        });
    }
}

pub struct AppInner {
    pub store: Arc<SqliteStore>,
    pub keyring: Arc<VaultKeyRing>,
    pub host_key: Key256,
    pub audit_signing_key: Arc<AuditSigningKey>,
    /// The only instance: its locks cover every use of a Service's Credentials.
    pub credentials: Arc<CredentialSlots<SqliteStore>>,
    pub upstream_oauth: Arc<UpstreamOAuthClient>,
    pub oauth: Arc<OAuthConnections<SqliteStore>>,
    pub jit: Arc<JitCoordinator<SqliteStore>>,
    pub gateway: Arc<McpGateway<SqliteStore>>,
    pub http_broker: Arc<HttpBroker<SqliteStore>>,
    pub ssh_broker: Arc<SshCaBroker<SqliteStore>>,
    pub secret_broker: Arc<GenericSecretBroker<SqliteStore>>,
    pub bundle_gateway: Arc<BundleGateway<SqliteStore>>,
    pub mitm_ca: Option<Arc<MitmCa>>,
    pub oidc_providers: Vec<OidcProviderConfig>,
    pub oidc_egress: EgressClientPool,
    pub cimd: CimdFetcher,
    pub oidc_states: RwLock<HashMap<String, PendingOidcState>>,
    pub dispatcher: Arc<dyn NotificationDispatcher>,
    pub webauthn: Arc<Webauthn>,
    pub rp_id: String,
    pub challenges: RwLock<HashMap<String, PendingWebAuthnChallenge>>,
    pub mfa_challenges: RwLock<HashMap<String, PendingMfaChallenge>>,
    /// Pending `mast login --browser` handoffs.
    pub cli_logins: CliLogins,
    pub auth_limiter: AuthRateLimiter,
    /// Per-address limit on starting CLI logins.
    pub cli_start_limiter: AuthRateLimiter,
    /// Per-address limit on CLI login polls, which are far more frequent than other attempts.
    pub cli_poll_limiter: AuthRateLimiter,
    /// Limits concurrent Argon2id derivations.
    pub kdf_semaphore: Arc<tokio::sync::Semaphore>,
    /// Policy evaluations running at once. See [`MAX_CONCURRENT_EVALUATIONS`].
    pub evaluation_slots: Arc<tokio::sync::Semaphore>,
    /// Serializes Vault Key rotations against concurrent membership / wrapper writes.
    pub vault_key_lock: Arc<tokio::sync::Mutex<()>>,
    /// Password unlock shared with the JIT coordinator's Unlock & Approve.
    pub vault_unlocker: Arc<VaultUnlocker<SqliteStore>>,
    pub public_base_url: String,
    /// `public_base_url` on the origin Passkeys belong to, which for a loopback address is
    /// `localhost`. For links a User opens in a browser.
    pub browser_base_url: String,
    pub public_origin: String,
    /// Origins accepted by the CSRF check (the public origin, plus the `localhost`
    /// alias for loopback-IP deployments so Passkeys can be used there).
    pub allowed_origins: Vec<String>,
    pub step_up_window_ms: i64,
    pub jit_step_up_window_ms: i64,
    pub session_ttl_ms: i64,
    pub cookie_secure: bool,
    /// See [`ServerConfig::setup_token`]. Good for nothing once there is a User.
    pub setup_token: Option<SecretString>,
}

#[derive(Clone)]
pub struct AppState(Arc<AppInner>);

impl Deref for AppState {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

impl AppState {
    /// Appends an Audit Event for `record`, as of now. Only for what changes nothing in the store:
    /// refusals, reads, and what happens in memory alone, such as unlocking a Vault. A write is
    /// audited by the store method that makes it, in the same transaction, and never by calling
    /// this next to it. See [`AuditRepo::append_audit_event`].
    pub async fn audit(&self, record: AuditRecord<'_>) -> MastResult<AuditEvent> {
        self.store.append_audit_event(record.at(now_ms())).await
    }

    pub fn new(
        store: Arc<SqliteStore>,
        host_key: Key256,
        config: ServerConfig,
    ) -> MastResult<Self> {
        let public = Url::parse(&config.public_base_url)
            .map_err(|_| MastError::Validation("public_base_url is not a valid URL".into()))?;
        if !matches!(public.scheme(), "http" | "https") {
            return Err(MastError::Validation(
                "public_base_url must be http(s)".into(),
            ));
        }
        if let Some(token) = &config.setup_token {
            let token = token.expose_secret();
            // JavaScript's `trim` also strips a byte order mark.
            let stripped = |c: char| c.is_whitespace() || c == '\u{feff}';
            if token.is_empty() || token.starts_with(stripped) || token.ends_with(stripped) {
                return Err(MastError::Validation(
                    "setup_token must not be empty or have whitespace around it".into(),
                ));
            }
        }
        let (webauthn, rp_id, allowed_origins, browser_url) = build_webauthn(&public)?;

        let keyring = Arc::new(VaultKeyRing::new());
        let credentials = Arc::new(CredentialSlots::new(store.clone(), keyring.clone()));
        let egress = Arc::new(EgressClientPool::default());
        let upstream_oauth = Arc::new(UpstreamOAuthClient::new(egress.clone()));
        let oauth = Arc::new(OAuthConnections::new(
            store.clone(),
            keyring.clone(),
            credentials.clone(),
            upstream_oauth.clone(),
        ));
        let dispatcher: Arc<dyn NotificationDispatcher> =
            Arc::new(HttpNotificationDispatcher::new()?);
        let mut jit_config = JitConfig::new(config.public_base_url.clone(), host_key.clone());
        jit_config.hold_window = config.jit_hold;
        jit_config.default_request_ttl = config.jit_request_ttl;
        let kdf_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_KDFS));
        let vault_key_lock = Arc::new(tokio::sync::Mutex::new(()));
        let vault_unlocker = Arc::new(VaultUnlocker::new(
            store.clone(),
            keyring.clone(),
            kdf_semaphore.clone(),
            vault_key_lock.clone(),
        ));
        let jit = Arc::new(JitCoordinator::new(
            store.clone(),
            vault_unlocker.clone(),
            dispatcher.clone(),
            jit_config,
        ));
        let gateway = Arc::new(McpGateway::new(
            store.clone(),
            keyring.clone(),
            credentials.clone(),
            oauth.clone(),
            egress,
            jit.clone(),
        ));
        let http_broker = Arc::new(
            HttpBroker::new(store.clone(), keyring.clone(), credentials.clone())
                .with_oauth_provider(Arc::new(GatewayOAuthProvider(gateway.clone())))
                .with_upstream_timeout(config.proxy_timeout),
        );
        let ssh_broker = Arc::new(SshCaBroker::new(store.clone(), credentials.clone()));
        let secret_broker = Arc::new(GenericSecretBroker::new(
            store.clone(),
            keyring.clone(),
            credentials.clone(),
        ));
        let bundle_gateway = Arc::new(BundleGateway::new(gateway.clone(), store.clone()));
        let audit_signing_key = config
            .audit_signing_key
            .unwrap_or_else(|| Arc::new(AuditSigningKey::generate()));
        Ok(Self(Arc::new(AppInner {
            store,
            keyring,
            host_key,
            audit_signing_key,
            credentials,
            upstream_oauth,
            oauth,
            jit,
            gateway,
            http_broker,
            ssh_broker,
            secret_broker,
            bundle_gateway,
            mitm_ca: config.mitm_ca,
            oidc_providers: config.oidc_providers,
            oidc_egress: EgressClientPool::default(),
            cimd: config.cimd,
            oidc_states: RwLock::default(),
            dispatcher,
            webauthn: Arc::new(webauthn),
            rp_id,
            challenges: RwLock::default(),
            mfa_challenges: RwLock::default(),
            cli_logins: CliLogins::new(config.cli_login_ttl),
            auth_limiter: AuthRateLimiter::new(60_000, 20),
            cli_start_limiter: AuthRateLimiter::new(60_000, 20).with_max_keys(MAX_CLI_CLIENTS),
            cli_poll_limiter: AuthRateLimiter::new(60_000, CLI_POLLS_PER_MINUTE)
                .with_max_keys(MAX_CLI_CLIENTS),
            kdf_semaphore,
            evaluation_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_EVALUATIONS)),
            vault_key_lock,
            vault_unlocker,
            browser_base_url: browser_url.as_str().trim_end_matches('/').to_owned(),
            public_origin: public.origin().ascii_serialization(),
            allowed_origins,
            cookie_secure: public.scheme() == "https",
            public_base_url: config.public_base_url,
            step_up_window_ms: config.step_up_window_ms,
            jit_step_up_window_ms: config.jit_step_up_window_ms,
            session_ttl_ms: config.session_ttl_ms,
            setup_token: config.setup_token,
        })))
    }

    /// Unseals every `auto_unlock` Vault with the host key. Returns how many unlocked.
    pub async fn bootstrap_auto_unlock_vaults(&self) -> MastResult<usize> {
        let mut unlocked = 0;
        for vault in self.store.list_all_auto_unlock_vaults().await? {
            match vault_keys::unwrap_with_host_key(&*self.store, &self.host_key, &vault).await {
                Ok(key) => {
                    self.keyring.unlock(&vault, key);
                    unlocked += 1;
                }
                Err(error) => {
                    tracing::warn!(vault_id = %vault.id, %error, "auto-unlock failed");
                }
            }
        }
        Ok(unlocked)
    }

    /// Periodically evicts idle Vault Keys, expired sessions, OAuth flows, and challenges.
    pub fn spawn_sweeper(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                interval.tick().await;
                state.sweep().await;
            }
        })
    }

    pub async fn sweep(&self) {
        let locked = self.keyring.sweep_expired();
        if !locked.is_empty() {
            tracing::info!(count = locked.len(), "auto-locked idle vaults");
        }
        let now = now_ms();
        self.auth_limiter.sweep(now);
        self.cli_start_limiter.sweep(now);
        self.cli_poll_limiter.sweep(now);
        self.purge_cli_logins().await;
        if let Err(error) = self.store.delete_expired_sessions(now).await {
            tracing::warn!(%error, "session sweep failed");
        }
        if let Err(error) = self.store.purge_expired_oauth_flows(now).await {
            tracing::warn!(%error, "oauth flow sweep failed");
        }
        if let Err(error) = self.store.purge_expired_inbound_oauth_codes(now).await {
            tracing::warn!(%error, "inbound oauth code sweep failed");
        }
        // After the codes, which keep their client.
        if let Err(error) = self.store.purge_expired_inbound_oauth_clients(now).await {
            tracing::warn!(%error, "inbound oauth client sweep failed");
        }
        if let Err(error) = self.store.purge_expired_approval_action_tokens(now).await {
            tracing::warn!(%error, "approval action token sweep failed");
        }
        if let Err(error) = self.store.purge_expired_full_args(now).await {
            tracing::warn!(%error, "approval argument sweep failed");
        }
        let instant = Instant::now();
        self.challenges_write()
            .retain(|_, challenge| challenge.expires_at > instant);
        self.mfa_challenges_write()
            .retain(|_, challenge| challenge.expires_at > instant);
        self.oidc_states_write()
            .retain(|_, pending| pending.expires_at > instant);
    }

    /// Forgets expired CLI logins and revokes sessions that were approved but never collected.
    pub async fn purge_cli_logins(&self) {
        for (login_id, hash) in self.cli_logins.purge_expired() {
            match self.store.delete_session_by_hash(&hash).await {
                Ok(_) => self.cli_logins.forget_uncollected(&login_id),
                // Kept, so that the next sweep tries again.
                Err(error) => {
                    tracing::warn!(%error, "uncollected CLI session revocation failed");
                }
            }
        }
    }

    /// Stores a pending OIDC login under a fresh random `state` and returns `(state, browser_token)`.
    pub fn insert_oidc_state(
        &self,
        provider_id: &str,
        nonce: String,
        code_verifier: SecretString,
    ) -> (String, String) {
        let (id, _) = mast_crypto::generate_session_token();
        let id = id.expose_secret().to_owned();
        let (browser_token, _) = mast_crypto::generate_session_token();
        let browser_token = browser_token.expose_secret().to_owned();
        let now = Instant::now();
        let mut states = self.oidc_states_write();
        states.retain(|_, pending| pending.expires_at > now);
        states.insert(
            id.clone(),
            PendingOidcState {
                provider_id: provider_id.to_owned(),
                nonce,
                browser_token: browser_token.clone(),
                code_verifier,
                expires_at: now + OIDC_STATE_TTL,
            },
        );
        (id, browser_token)
    }

    /// Single-use: removes the pending OIDC state even if it already expired.
    pub fn take_oidc_state(&self, state: &str) -> Option<PendingOidcState> {
        self.oidc_states_write()
            .remove(state)
            .filter(|pending| pending.expires_at > Instant::now())
    }

    fn oidc_states_write(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, PendingOidcState>> {
        self.oidc_states.write().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.clear();
            guard
        })
    }

    pub fn insert_challenge(&self, kind: ChallengeKind) -> MastResult<String> {
        let user_id = kind.user_id().clone();
        let (id, _) = mast_crypto::generate_session_token();
        let id = id.expose_secret().to_owned();
        let mut challenges = self.challenges_write();
        let now = Instant::now();
        if challenges.len() >= MAX_PENDING_CHALLENGES / 2 {
            challenges.retain(|_, challenge| challenge.expires_at > now);
        }
        let user_count = challenges
            .values()
            .filter(|c| c.expires_at > now && c.kind.user_id() == &user_id)
            .count();
        if user_count >= MAX_CHALLENGES_PER_USER || challenges.len() >= MAX_PENDING_CHALLENGES {
            challenges.retain(|_, challenge| challenge.expires_at > now);
            let user_count = challenges
                .values()
                .filter(|c| c.kind.user_id() == &user_id)
                .count();
            if user_count >= MAX_CHALLENGES_PER_USER || challenges.len() >= MAX_PENDING_CHALLENGES {
                return Err(MastError::RateLimited(
                    "Too many pending Passkey challenges; try again shortly".into(),
                ));
            }
        }
        challenges.insert(
            id.clone(),
            PendingWebAuthnChallenge {
                kind,
                expires_at: now + CHALLENGE_TTL,
            },
        );
        Ok(id)
    }

    /// Single-use: removes the challenge regardless of whether it is still valid.
    pub fn take_challenge(&self, id: &str) -> Option<ChallengeKind> {
        self.challenges_write()
            .remove(id)
            .filter(|challenge| challenge.expires_at > Instant::now())
            .map(|challenge| challenge.kind)
    }

    fn challenges_write(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, PendingWebAuthnChallenge>> {
        self.challenges.write().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.clear();
            guard
        })
    }

    pub fn insert_mfa_challenge(
        &self,
        user_id: UserId,
        expected_password_hash: String,
    ) -> MastResult<String> {
        let (id, _) = mast_crypto::generate_session_token();
        let id = id.expose_secret().to_owned();
        let now = Instant::now();
        let mut challenges = self.mfa_challenges_write();
        if challenges.len() >= MAX_PENDING_CHALLENGES / 2 {
            challenges.retain(|_, c| c.expires_at > now);
        }
        let user_count = challenges
            .values()
            .filter(|c| c.expires_at > now && c.user_id == user_id)
            .count();
        if user_count >= MAX_CHALLENGES_PER_USER || challenges.len() >= MAX_PENDING_CHALLENGES {
            challenges.retain(|_, c| c.expires_at > now);
            let user_count = challenges.values().filter(|c| c.user_id == user_id).count();
            if user_count >= MAX_CHALLENGES_PER_USER || challenges.len() >= MAX_PENDING_CHALLENGES {
                return Err(MastError::RateLimited(
                    "Too many pending login verification challenges; try again shortly".into(),
                ));
            }
        }
        challenges.insert(
            id.clone(),
            PendingMfaChallenge {
                user_id,
                expected_password_hash,
                attempts: 0,
                in_flight: false,
                expires_at: now + CHALLENGE_TTL,
            },
        );
        Ok(id)
    }

    /// Inspects an active MFA challenge without claiming or burning it (used by
    /// `POST /auth/mfa/passkey/start` so retrying a cancelled browser prompt does not
    /// consume attempts).
    pub fn peek_mfa_challenge(&self, id: &str) -> Option<(UserId, String)> {
        if !is_valid_challenge_id_shape(id) {
            return None;
        }
        let now = Instant::now();
        let mut challenges = self.mfa_challenges_write();
        let challenge = challenges.get(id)?;
        if challenge.expires_at <= now || challenge.attempts >= MAX_MFA_CHALLENGE_ATTEMPTS {
            challenges.remove(id);
            return None;
        }
        Some((
            challenge.user_id.clone(),
            challenge.expected_password_hash.clone(),
        ))
    }

    /// Acquires an exclusive in-flight lease on `id`. Rejects malformed, unknown, expired,
    /// burned, or concurrently in-flight challenges without allocating limiter state.
    pub fn begin_mfa_challenge(
        &self,
        id: &str,
    ) -> Result<MfaChallengeLease, MfaChallengeBeginError> {
        if !is_valid_challenge_id_shape(id) {
            return Err(MfaChallengeBeginError::NotFound);
        }
        let now = Instant::now();
        let mut challenges = self.mfa_challenges_write();
        let Some(challenge) = challenges.get_mut(id) else {
            return Err(MfaChallengeBeginError::NotFound);
        };
        if challenge.expires_at <= now || challenge.attempts >= MAX_MFA_CHALLENGE_ATTEMPTS {
            challenges.remove(id);
            return Err(MfaChallengeBeginError::NotFound);
        }
        if challenge.in_flight {
            return Err(MfaChallengeBeginError::Busy);
        }
        challenge.in_flight = true;
        let user_id = challenge.user_id.clone();
        let expected_password_hash = challenge.expected_password_hash.clone();
        drop(challenges);
        Ok(MfaChallengeLease {
            state: self.clone(),
            id: id.to_owned(),
            user_id,
            expected_password_hash,
            settled: false,
        })
    }

    fn mfa_challenges_write(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, PendingMfaChallenge>> {
        self.mfa_challenges.write().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.clear();
            guard
        })
    }

    pub fn is_vault_unlocked(&self, vault: &Vault) -> bool {
        self.keyring.is_unlocked(&vault.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_limiter_refuses_new_keys_without_touching_existing_quotas() {
        let limiter = AuthRateLimiter::new(1_000, 2).with_max_keys(2);
        let attempt = |key: &str, now| limiter.check_and_record(key, now).is_ok();
        assert!(attempt("a", 0) && attempt("b", 500));
        for n in 0..100 {
            assert!(!attempt(&format!("flood-{n}"), 600));
        }
        assert_eq!(limiter.buckets.lock().unwrap().len(), 2);
        // `a` has one attempt left, not two.
        assert!(attempt("a", 700));
        assert!(!attempt("a", 800));
        // An expired key makes room, a live one does not.
        assert!(attempt("c", 1_600));
        assert!(!attempt("d", 1_600));
    }

    #[test]
    fn browser_links_use_the_origin_passkeys_belong_to() {
        let browser = |raw: &str| build_webauthn(&Url::parse(raw).unwrap()).unwrap().3;
        assert_eq!(
            browser("http://127.0.0.1:8443").as_str(),
            "http://localhost:8443/"
        );
        assert_eq!(
            browser("http://[::1]:8443").as_str(),
            "http://localhost:8443/"
        );
        for unchanged in [
            "http://localhost:8443/",
            "https://mast.example.test/",
            "https://mast.example.test/sub",
            "http://192.0.2.1:8443/",
        ] {
            assert_eq!(browser(unchanged).as_str(), unchanged);
        }
    }
}
