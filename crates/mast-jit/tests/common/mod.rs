#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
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

pub struct Harness {
    pub store: Arc<SqliteStore>,
    pub keyring: Arc<VaultKeyRing>,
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
    let dispatcher = Arc::new(RecordingDispatcher::default());
    let mut config = JitConfig::new(BASE_URL, channel_key.clone());
    config.hold_window = opts.hold_window;
    let active: Arc<dyn NotificationDispatcher> =
        dispatcher_override.unwrap_or_else(|| dispatcher.clone());
    let coordinator = Arc::new(JitCoordinator::new(
        store.clone(),
        keyring.clone(),
        active,
        config,
    ));
    Harness {
        store,
        keyring,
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
            args,
            call_hash_override: None,
        }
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
        let id = NotificationChannelId::new();
        let channel = NotificationChannel {
            config_enc: encrypt_channel_config(&self.channel_key, &id, &self.user.id, &config)
                .unwrap(),
            id,
            user_id: self.user.id.clone(),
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

    pub async fn add_default_ntfy(&self) {
        self.add_channel(ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.test".into(),
            topic: "mast-alerts".into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
        })
        .await;
    }

    /// Stores a master-password wrapper (cheap Argon2 params) and returns the Vault Key.
    pub async fn add_master_password_wrapper(&self) -> Key256 {
        let vault_key = Key256::generate();
        let mut params = Argon2KdfParams::generate();
        params.m = 1024;
        params.t = 1;
        params.p = 1;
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
            vault_master_password: None,
        }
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
            JitOutcome::PendingTicket { approval_id, .. } => approval_id,
            other => panic!("expected PendingTicket, got {other:?}"),
        }
    }
}
