//! Shared application state: store, keyring, OAuth manager, JIT coordinator, MCP
//! gateway, WebAuthn relying party, and short-lived WebAuthn challenges.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use mast_core::*;
use mast_crypto::{Key256, VaultKeyRing};
use mast_jit::{
    HttpNotificationDispatcher, JitConfig, JitCoordinator, JitOutcome, JitRequestInput,
    NotificationDispatcher,
};
use mast_mcp::{JitApprovalHook, JitCallContext, JitResolution, McpGateway, OAuthManager};
use mast_store::{OAuthFlowRepo, SqliteStore, UserRepo, VaultRepo};
use url::Url;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::vault_keys;

/// Management-plane step-up window (vault/grant/credential changes).
pub const DEFAULT_STEP_UP_WINDOW_MS: i64 = 300_000;
/// JIT approval step-up window (architecture §4.1: "e.g., 60s for JIT approvals").
pub const DEFAULT_JIT_STEP_UP_WINDOW_MS: i64 = 60_000;
pub const DEFAULT_SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Externally visible origin, e.g. `https://mast.example.com` or `http://127.0.0.1:8443`.
    pub public_base_url: String,
    /// Inline JIT hold window before returning a `pending_approval` ticket.
    pub jit_hold: Duration,
    pub step_up_window_ms: i64,
    pub jit_step_up_window_ms: i64,
    pub session_ttl_ms: i64,
}

impl ServerConfig {
    pub fn new(public_base_url: impl Into<String>) -> Self {
        Self {
            public_base_url: public_base_url.into().trim_end_matches('/').to_owned(),
            jit_hold: mast_jit::DEFAULT_HOLD_WINDOW,
            step_up_window_ms: DEFAULT_STEP_UP_WINDOW_MS,
            jit_step_up_window_ms: DEFAULT_JIT_STEP_UP_WINDOW_MS,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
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
    },
    StepUp {
        user_id: UserId,
        session_id: SessionId,
        state: PasskeyAuthentication,
    },
}

/// WebAuthn needs a registrable domain as RP ID. Browsers (and webauthn-rs) reject IP
/// literals, so loopback-IP deployments use RP ID `localhost` on the same port/scheme.
fn build_webauthn(public: &Url) -> MastResult<(Webauthn, Vec<String>)> {
    let mut allowed = vec![public.origin().ascii_serialization()];
    let rp_origin = match public.host() {
        Some(url::Host::Domain(_)) => public.clone(),
        Some(url::Host::Ipv4(ip)) if ip.is_loopback() => localhost_alias(public, &mut allowed)?,
        Some(url::Host::Ipv6(ip)) if ip.is_loopback() => localhost_alias(public, &mut allowed)?,
        _ => {
            tracing::warn!("public_base_url host is an IP address; Passkeys require a DNS name");
            localhost_alias(public, &mut Vec::new())?
        }
    };
    let rp_id = rp_origin
        .domain()
        .ok_or_else(|| MastError::Validation("public_base_url needs a host".into()))?
        .to_owned();
    let webauthn = WebauthnBuilder::new(&rp_id, &rp_origin)
        .and_then(|b| b.rp_name("MAST").build())
        .map_err(|e| MastError::Validation(format!("WebAuthn configuration failed: {e}")))?;
    Ok((webauthn, allowed))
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

/// Bridges the gateway's `ask` hook to the Slice 2 JIT coordinator.
pub struct JitCoordinatorHook {
    jit: Arc<JitCoordinator<SqliteStore>>,
}

impl JitCoordinatorHook {
    pub fn new(jit: Arc<JitCoordinator<SqliteStore>>) -> Self {
        Self { jit }
    }
}

#[async_trait::async_trait]
impl JitApprovalHook for JitCoordinatorHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let args = approval_args(&ctx);
        let outcome = self
            .jit
            .request_approval(
                JitRequestInput {
                    grant: ctx.grant,
                    agent: ctx.agent,
                    service: ctx.service,
                    vault: ctx.vault,
                    capability: ctx.capability,
                    args,
                },
                now_ms(),
            )
            .await?;
        Ok(match outcome {
            // The coordinator already atomically claimed the inline Lease use, so the
            // gateway must not try to claim it a second time.
            JitOutcome::ApprovedInline { approval_id, .. } => JitResolution::Approved {
                approval_id,
                lease_id: None,
            },
            JitOutcome::PendingTicket {
                approval_id,
                review_path,
                expires_at,
                retry_hint,
            } => JitResolution::Pending {
                approval_id,
                review_path,
                expires_at,
                retry_hint,
            },
            JitOutcome::Denied {
                reason,
                cooldown_until,
            } => JitResolution::Denied {
                reason,
                cooldown_until,
            },
            JitOutcome::RateLimited { reason } => JitResolution::RateLimited { reason },
        })
    }
}

/// Reserved argument key binding an Approval Request to the gateway's exact call hash.
pub const CALL_BINDING_KEY: &str = "_mast_call_hash";

/// The gateway hands the hook scrubbed arguments only. When scrubbing did not change
/// them, they hash to the gateway's `call_hash`, so idempotent retries can claim the
/// approved Lease. When scrubbing did change them (redacted secrets, truncation,
/// `keys_only`), distinct real calls could share a scrubbed form; binding the real
/// `call_hash` keeps each approval tied to exactly one call (fail closed).
fn approval_args(ctx: &JitCallContext) -> serde_json::Value {
    let scrubbed_hash = compute_call_hash(
        ctx.agent.id.as_str(),
        ctx.service.id.as_str(),
        &ctx.capability,
        &ctx.sanitized_args,
    );
    if scrubbed_hash == ctx.call_hash {
        return ctx.sanitized_args.clone();
    }
    let mut args = match &ctx.sanitized_args {
        serde_json::Value::Object(map) => map.clone(),
        other => {
            let mut map = serde_json::Map::new();
            map.insert("arguments".into(), other.clone());
            map
        }
    };
    args.insert(CALL_BINDING_KEY.into(), hex::encode(&ctx.call_hash).into());
    serde_json::Value::Object(args)
}

pub struct AppInner {
    pub store: Arc<SqliteStore>,
    pub keyring: Arc<VaultKeyRing>,
    pub host_key: Key256,
    pub oauth: Arc<OAuthManager<SqliteStore>>,
    pub jit: Arc<JitCoordinator<SqliteStore>>,
    pub gateway: Arc<McpGateway<SqliteStore>>,
    pub dispatcher: Arc<dyn NotificationDispatcher>,
    pub webauthn: Arc<Webauthn>,
    pub challenges: RwLock<HashMap<String, PendingWebAuthnChallenge>>,
    pub public_base_url: String,
    pub public_origin: String,
    /// Origins accepted by the CSRF check (the public origin, plus the `localhost`
    /// alias for loopback-IP deployments so Passkeys can be used there).
    pub allowed_origins: Vec<String>,
    pub step_up_window_ms: i64,
    pub jit_step_up_window_ms: i64,
    pub session_ttl_ms: i64,
    pub cookie_secure: bool,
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
        let (webauthn, allowed_origins) = build_webauthn(&public)?;

        let keyring = Arc::new(VaultKeyRing::new());
        let oauth = Arc::new(OAuthManager::new(store.clone(), keyring.clone())?);
        let dispatcher: Arc<dyn NotificationDispatcher> =
            Arc::new(HttpNotificationDispatcher::new()?);
        let mut jit_config = JitConfig::new(config.public_base_url.clone(), host_key.clone());
        jit_config.hold_window = config.jit_hold;
        let jit = Arc::new(JitCoordinator::new(
            store.clone(),
            keyring.clone(),
            dispatcher.clone(),
            jit_config,
        ));
        let gateway = Arc::new(McpGateway::new(
            store.clone(),
            keyring.clone(),
            oauth.clone(),
            Arc::new(JitCoordinatorHook::new(jit.clone())),
        ));
        Ok(Self(Arc::new(AppInner {
            store,
            keyring,
            host_key,
            oauth,
            jit,
            gateway,
            dispatcher,
            webauthn: Arc::new(webauthn),
            challenges: RwLock::default(),
            public_origin: public.origin().ascii_serialization(),
            allowed_origins,
            cookie_secure: public.scheme() == "https",
            public_base_url: config.public_base_url,
            step_up_window_ms: config.step_up_window_ms,
            jit_step_up_window_ms: config.jit_step_up_window_ms,
            session_ttl_ms: config.session_ttl_ms,
        })))
    }

    /// Unseals every `auto_unlock` Vault with the host key. Returns how many unlocked.
    pub async fn bootstrap_auto_unlock_vaults(&self) -> MastResult<usize> {
        let mut unlocked = 0;
        for vault in self.store.list_all_auto_unlock_vaults().await? {
            match vault_keys::unwrap_with_host_key(&*self.store, &self.host_key, &vault).await {
                Ok(key) => {
                    self.keyring.unlock(
                        vault.id.clone(),
                        key,
                        vault.lock_policy,
                        vault.auto_lock_seconds,
                    );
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
        if let Err(error) = self.store.delete_expired_sessions(now).await {
            tracing::warn!(%error, "session sweep failed");
        }
        if let Err(error) = self.store.purge_expired_oauth_flows(now).await {
            tracing::warn!(%error, "oauth flow sweep failed");
        }
        let instant = Instant::now();
        self.challenges_write()
            .retain(|_, challenge| challenge.expires_at > instant);
    }

    pub fn insert_challenge(&self, kind: ChallengeKind) -> String {
        let (id, _) = mast_crypto::generate_session_token();
        let id = id.expose_secret().to_owned();
        let mut challenges = self.challenges_write();
        let now = Instant::now();
        challenges.retain(|_, challenge| challenge.expires_at > now);
        challenges.insert(
            id.clone(),
            PendingWebAuthnChallenge {
                kind,
                expires_at: now + CHALLENGE_TTL,
            },
        );
        id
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

    pub fn is_vault_unlocked(&self, vault: &Vault) -> bool {
        self.keyring.is_unlocked(&vault.id)
    }
}
