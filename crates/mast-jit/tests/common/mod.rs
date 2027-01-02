#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use mast_access::vault::VaultUnlocker;
use mast_core::*;
use mast_crypto::{Argon2KdfParams, Key256, VaultKeyRing};
use mast_jit::*;
use mast_store::*;

pub const BASE_URL: &str = "https://mast.example.test";
pub const MASTER_PASSWORD: &str = "correct horse battery staple";

/// Records every alert instead of sending it.
#[derive(Default)]
pub struct RecordingDispatcher {
    pub sent: Mutex<Vec<(NotificationChannelKind, ApprovalAlert)>>,
    /// ntfy topic of every recorded alert, identifying the receiving channel.
    pub topics: Mutex<Vec<String>>,
    /// What each recorded alert was allowed to connect to besides public addresses.
    pub egress: Mutex<Vec<ChannelEgress>>,
}

impl RecordingDispatcher {
    pub fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    /// Waits for spawned fire-and-forget sends to land.
    pub async fn wait_for(&self, n: usize) {
        for _ in 0..200 {
            if self.count() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("expected {n} dispatches, saw {}", self.count());
    }
}

#[async_trait]
impl NotificationDispatcher for RecordingDispatcher {
    async fn send(
        &self,
        config: &ChannelConfig,
        alert: &ApprovalAlert,
    ) -> MastResult<DeliveryResult> {
        if let ChannelConfig::Ntfy { topic, .. } = config {
            self.topics.lock().unwrap().push(topic.clone());
        }
        self.egress.lock().unwrap().push(config.egress().clone());
        self.sent
            .lock()
            .unwrap()
            .push((config.kind(), alert.clone()));
        Ok(DeliveryResult {
            delivered: true,
            status: Some(200),
            detail: "recorded".into(),
        })
    }
}

/// Argon2id parameters cheap enough for tests.
pub fn cheap_kdf_params() -> Argon2KdfParams {
    let mut params = Argon2KdfParams::generate();
    params.m = 1024;
    params.t = 1;
    params.p = 1;
    params
}

pub struct Harness {
    pub store: Arc<SqliteStore>,
    pub keyring: Arc<VaultKeyRing>,
    pub kdf_permits: Arc<tokio::sync::Semaphore>,
    pub key_lock: Arc<tokio::sync::Mutex<()>>,
    pub dispatcher: Arc<RecordingDispatcher>,
    pub coordinator: Arc<JitCoordinator<SqliteStore>>,
    pub channel_key: Key256,
    pub user: User,
    pub vault: Vault,
    pub service: Service,
    pub agent: Agent,
    pub grant: Grant,
}

pub struct Options {
    pub hold_window: Duration,
    pub lock_policy: VaultLockPolicy,
    pub max_pending_approvals: i64,
    pub deny_cooldown_seconds: i64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hold_window: Duration::from_millis(50),
            lock_policy: VaultLockPolicy::AutoUnlock,
            max_pending_approvals: 3,
            deny_cooldown_seconds: 300,
        }
    }
}

pub async fn harness(opts: Options) -> Harness {
    harness_with(opts, None).await
}

pub async fn harness_with(
    opts: Options,
    dispatcher_override: Option<Arc<dyn NotificationDispatcher>>,
) -> Harness {
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let t0 = now_ms();
    let user = User {
        id: UserId::new(),
        username: "owner".into(),
        display_name: "Owner".into(),
        email: None,
        password_hash: None,
        role: UserRole::Admin,
        require_strong_auth: false,
        disabled_at: None,
        created_at: t0,
        updated_at: t0,
    };
    store.create_user(&user).await.unwrap();
    let vault = Vault {
        id: VaultId::new(),
        owner_user_id: user.id.clone(),
        slug: "personal".into(),
        display_name: "Personal".into(),
        lock_policy: opts.lock_policy,
        auto_lock_seconds: None,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: t0,
        updated_at: t0,
    };
    store.create_vault(&vault).await.unwrap();
    let service = Service {
        id: ServiceId::new(),
        vault_id: vault.id.clone(),
        slug: "cloudflare".into(),
        display_name: "Cloudflare".into(),
        service_kind: ServiceKind::McpRemote,
        upstream_url: Some("https://mcp.example.com/mcp".into()),
        mcp_transport: Some(McpTransport::Auto),
        auth_mode: AuthMode::Oauth21,
        config_json: "{}".into(),
        audit_redaction_mode: AuditRedactionMode::TruncatedScrubbed,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: t0,
        updated_at: t0,
    };
    store.create_service(&service).await.unwrap();
    let agent = Agent {
        id: AgentId::new(),
        owner_user_id: user.id.clone(),
        slug: "workstation".into(),
        display_name: "Workstation".into(),
        description: String::new(),
        disabled_at: None,
        created_at: t0,
        updated_at: t0,
    };
    store.create_agent(&agent).await.unwrap();
    let grant = Grant {
        id: GrantId::new(),
        agent_id: agent.id.clone(),
        service_id: service.id.clone(),
        granted_by_user_id: user.id.clone(),
        unknown_tool_action: UnknownToolAction::Ask,
        max_pending_approvals: opts.max_pending_approvals,
        deny_cooldown_seconds: opts.deny_cooldown_seconds,
        expires_at: None,
        revoked_at: None,
        created_at: t0,
        updated_at: t0,
    };
    store.create_grant(&grant).await.unwrap();

    let channel_key = Key256::generate();
    let keyring = Arc::new(VaultKeyRing::new());
    if vault.lock_policy == VaultLockPolicy::AutoUnlock {
        keyring.unlock(&vault, Key256::generate());
    }
    let dispatcher = Arc::new(RecordingDispatcher::default());
    let mut config = JitConfig::new(BASE_URL, channel_key.clone());
    config.hold_window = opts.hold_window;
    let active: Arc<dyn NotificationDispatcher> =
        dispatcher_override.unwrap_or_else(|| dispatcher.clone());
    let kdf_permits = Arc::new(tokio::sync::Semaphore::new(1));
    let key_lock = Arc::new(tokio::sync::Mutex::new(()));
    let coordinator = Arc::new(JitCoordinator::new(
        store.clone(),
        Arc::new(VaultUnlocker::new(
            store.clone(),
            keyring.clone(),
            kdf_permits.clone(),
            key_lock.clone(),
        )),
        active,
        config,
    ));
    Harness {
        store,
        keyring,
        kdf_permits,
        key_lock,
        dispatcher,
        coordinator,
        channel_key,
        user,
        vault,
        service,
        agent,
        grant,
    }
}

impl Harness {
    pub fn input(&self, capability: &str, args: serde_json::Value) -> JitRequestInput {
        JitRequestInput {
            grant: self.grant.clone(),
            agent: self.agent.clone(),
            service: self.service.clone(),
            vault: self.vault.clone(),
            capability: capability.into(),
            args: CallArgs::new(args),
            summary_args: None,
            may_hold: true,
            agent_token: None,
        }
    }

    /// Spends a Lease that covers the call, like a call that runs on it.
    pub async fn claim(
        &self,
        capability: &str,
        call_hash: &[u8],
        now_ms: i64,
    ) -> Option<EphemeralLease> {
        let token_id = AgentTokenId::new();
        let token = AgentToken {
            id: token_id.clone(),
            agent_id: self.agent.id.clone(),
            label: "claims".into(),
            token_prefix: token_id.to_string(),
            token_hash: token_id.as_str().as_bytes().to_vec(),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: now_ms,
        };
        self.store.create_agent_token(&token).await.unwrap();
        // As of 0, so that only the claim checks the expiry.
        let leases = self.store.list_active_leases(&self.grant.id, capability, 0);
        let leases: Vec<_> = leases
            .await
            .unwrap()
            .into_iter()
            .map(|lease| LeaseRef {
                lease_id: lease.id,
                approval_id: lease.approval_request_id,
            })
            .collect();
        let rules = self.store.list_policy_rules(&self.grant.id).await;
        let claim = LeaseClaim {
            leases: &leases,
            token_id: &token_id,
            grant: &self.grant,
            service: &self.service,
            rules: &rules.unwrap(),
            capability,
            call_hash,
            now_ms,
        };
        self.store.claim_lease(claim).await.unwrap()
    }

    pub fn call_hash(&self, capability: &str, args: &serde_json::Value) -> Vec<u8> {
        compute_call_hash(
            self.agent.id.as_str(),
            self.service.id.as_str(),
            capability,
            args,
        )
    }

    pub async fn add_channel(&self, config: ChannelConfig) -> NotificationChannel {
        self.add_channel_for(&self.user.id, config).await
    }

    pub async fn add_channel_for(
        &self,
        user_id: &UserId,
        config: ChannelConfig,
    ) -> NotificationChannel {
        let id = NotificationChannelId::new();
        let channel = NotificationChannel {
            config_enc: encrypt_channel_config(&self.channel_key, &id, user_id, &config).unwrap(),
            id,
            user_id: user_id.clone(),
            kind: config.kind(),
            display_name: "phone".into(),
            enabled: true,
            created_at: now_ms(),
            updated_at: now_ms(),
        };
        self.store
            .create_notification_channel(&channel)
            .await
            .unwrap();
        channel
    }

    /// Adds an enabled ntfy channel owned by `user_id`, using `topic` to identify it.
    pub async fn add_ntfy_for(&self, user_id: &UserId, topic: &str) {
        let config = ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.test".into(),
            topic: topic.into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        };
        let id = NotificationChannelId::new();
        let channel = NotificationChannel {
            config_enc: encrypt_channel_config(&self.channel_key, &id, user_id, &config).unwrap(),
            id,
            user_id: user_id.clone(),
            kind: config.kind(),
            display_name: topic.into(),
            enabled: true,
            created_at: now_ms(),
            updated_at: now_ms(),
        };
        self.store
            .create_notification_channel(&channel)
            .await
            .unwrap();
    }

    /// Creates a User and adds them to the harness Vault with `role`.
    pub async fn add_member(&self, username: &str, role: VaultMemberRole) -> User {
        let t0 = now_ms();
        let user = User {
            id: UserId::new(),
            username: username.into(),
            display_name: username.into(),
            email: None,
            password_hash: None,
            role: UserRole::Member,
            require_strong_auth: false,
            disabled_at: None,
            created_at: t0,
            updated_at: t0,
        };
        self.store.create_user(&user).await.unwrap();
        self.store
            .upsert_vault_member(&VaultMember {
                vault_id: self.vault.id.clone(),
                user_id: user.id.clone(),
                role,
                added_by_user_id: Some(self.user.id.clone()),
                created_at: t0,
                updated_at: t0,
            })
            .await
            .unwrap();
        user
    }

    /// Gives `user` a password-sealed hybrid PQ keypair and wraps `vault_key` to it.
    pub async fn add_user_pq_wrapper(&self, user: &User, password: &str, vault_key: &Key256) {
        let pair = mast_crypto::UserPqKeypair::generate();
        let params = cheap_kdf_params();
        let sealed = mast_crypto::seal_user_pq_secret(
            &user.id,
            1,
            &pair.secret_key,
            &SecretString::new(password),
            &params,
        )
        .unwrap();
        self.store
            .upsert_user_pq_key(&UserPqKey {
                user_id: user.id.clone(),
                key_version: 1,
                suite_id: CryptoSuiteId::Argon2idXChaCha20Poly1305V1,
                public_key: pair.public_key.clone(),
                kdf_params_json: serde_json::to_string(&params).unwrap(),
                encrypted_secret_key: sealed,
                created_at: now_ms(),
                updated_at: now_ms(),
            })
            .await
            .unwrap();
        let wrapped = mast_crypto::wrap_vault_key_for_user_pq(
            &self.vault.id,
            u32::try_from(self.vault.kek_version).unwrap(),
            &user.id,
            vault_key,
            &pair.public_key,
        )
        .unwrap();
        self.store
            .add_vault_key_wrapper(&VaultKeyWrapper {
                id: VaultKeyWrapperId::new(),
                vault_id: self.vault.id.clone(),
                user_id: Some(user.id.clone()),
                wrapper_kind: WrapperKind::UserPqWrapped,
                suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
                kek_version: self.vault.kek_version,
                kdf_params_json: None,
                wrapped_vk: wrapped,
                created_at: now_ms(),
            })
            .await
            .unwrap();
    }

    /// An ntfy channel that opted in to quick actions.
    pub async fn add_quick_ntfy(&self) {
        self.add_channel(ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.test".into(),
            topic: "t".into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
            allow_quick_actions: true,
            egress: ChannelEgress::default(),
        })
        .await;
    }

    pub async fn add_default_ntfy(&self) {
        self.add_channel(ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.test".into(),
            topic: "mast-alerts".into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        })
        .await;
    }

    /// Stores a master-password wrapper (cheap Argon2 params) and returns the Vault Key.
    pub async fn add_master_password_wrapper(&self) -> Key256 {
        let vault_key = Key256::generate();
        let params = cheap_kdf_params();
        let wrapped = mast_crypto::wrap_vault_key_with_password(
            &SecretString::new(MASTER_PASSWORD),
            &params,
            &self.vault.id,
            1,
            &vault_key,
        )
        .unwrap();
        self.store
            .add_vault_key_wrapper(&VaultKeyWrapper {
                id: VaultKeyWrapperId::new(),
                vault_id: self.vault.id.clone(),
                user_id: None,
                wrapper_kind: WrapperKind::MasterPassword,
                suite_id: CryptoSuiteId::Argon2idXChaCha20Poly1305V1,
                kek_version: 1,
                kdf_params_json: Some(serde_json::to_string(&params).unwrap()),
                wrapped_vk: wrapped,
                created_at: now_ms(),
            })
            .await
            .unwrap();
        vault_key
    }

    pub fn decide(&self, approval_id: &ApprovalRequestId, decision: DecisionAction) -> DecideInput {
        DecideInput {
            approval_id: approval_id.clone(),
            approver_user_id: self.user.id.clone(),
            decision,
            via: DecisionVia::Session,
            vault_master_password: None,
            passkey_approval: None,
        }
    }

    /// Waits until every task that was spawned on this single-threaded test runtime ended, or
    /// waits for something else than the store.
    pub async fn settle(&self) {
        let metrics = tokio::runtime::Handle::current().metrics();
        let mut quiet = 0;
        for _ in 0..2_000 {
            quiet = if metrics.num_alive_tasks() == 0 {
                quiet + 1
            } else {
                0
            };
            if quiet == 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("tasks are still running");
    }

    pub async fn approvals(&self, status: Option<ApprovalStatus>) -> Vec<ApprovalSummary> {
        let filter = ApprovalListFilter {
            status,
            now_ms: now_ms(),
            before: None,
            limit: 100,
        };
        self.store
            .list_approvals_for_approver(&self.user.id, &filter)
            .await
            .unwrap()
    }

    pub async fn audit_types(&self) -> Vec<String> {
        self.store
            .list_all_audit_events_ordered()
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.event_type)
            .collect()
    }

    pub async fn pending_ticket(
        &self,
        capability: &str,
        args: serde_json::Value,
    ) -> ApprovalRequestId {
        match self
            .coordinator
            .request_approval(self.input(capability, args), now_ms())
            .await
            .unwrap()
        {
            JitOutcome::PendingTicket(PendingApproval { approval_id, .. }) => approval_id,
            other => panic!("expected PendingTicket, got {other:?}"),
        }
    }
}
