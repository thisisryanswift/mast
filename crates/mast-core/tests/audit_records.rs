//! The stored form of every typed Audit Event. The expected rows are literals on purpose: they
//! are what clients filter on and what the hash chain of existing installations contains.

use std::collections::BTreeSet;

use mast_core::{audit::ProxiedRequest, *};
use serde_json::{Value, json};

const NOW: i64 = 1_700_000_000_000;
/// Planted in every field that must never be stored.
const SECRET: &str = "s3ntinel-must-never-be-stored";

struct World {
    user: User,
    target: UserId,
    vault: Vault,
    service: Service,
    agent: Agent,
    token: AgentToken,
    grant: Grant,
    rule: PolicyRule,
    credential: CredentialId,
    lease: LeaseId,
    approval: ApprovalRequest,
    action_token: ApprovalActionToken,
    bundle: Bundle,
    passkey: UserPasskey,
    channel: NotificationChannel,
    member: VaultMember,
    invite: UserInvite,
    client: InboundOAuthClient,
    code: InboundOAuthCode,
    session: SessionId,
    record: CallRecord,
    capability: Scrubbed<String>,
    changes: CatalogChanges,
}

fn secret_bytes() -> Vec<u8> {
    SECRET.as_bytes().to_vec()
}

fn world() -> World {
    let user = UserId::from("user-1");
    let vault = VaultId::from("vault-1");
    let service = ServiceId::from("service-1");
    let agent = AgentId::from("agent-1");
    let grant = GrantId::from("grant-1");
    let approval = ApprovalRequestId::from("approval-1");
    World {
        user: User {
            id: user.clone(),
            username: "alice".into(),
            display_name: "Alice".into(),
            email: Some(SECRET.into()),
            password_hash: Some(SECRET.into()),
            role: UserRole::Admin,
            require_strong_auth: false,
            disabled_at: None,
            created_at: NOW,
            updated_at: NOW,
        },
        target: UserId::from("user-2"),
        vault: Vault {
            id: vault.clone(),
            owner_user_id: UserId::from("owner-1"),
            slug: "personal".into(),
            display_name: "Personal".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds: Some(900),
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: NOW,
            updated_at: NOW,
        },
        service: Service {
            id: service.clone(),
            vault_id: vault.clone(),
            slug: "dns".into(),
            display_name: "DNS".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some(format!("https://example.com/{SECRET}")),
            mcp_transport: None,
            auth_mode: AuthMode::StaticBearer,
            config_json: json!({ "header": SECRET }).to_string(),
            audit_redaction_mode: AuditRedactionMode::TruncatedScrubbed,
            discovered_tools_json: Some(SECRET.into()),
            tools_synced_at: None,
            enabled: true,
            created_at: NOW,
            updated_at: NOW,
        },
        agent: Agent {
            id: agent.clone(),
            owner_user_id: user.clone(),
            slug: "harness".into(),
            display_name: "Harness".into(),
            description: SECRET.into(),
            disabled_at: None,
            created_at: NOW,
            updated_at: NOW,
        },
        token: AgentToken {
            id: AgentTokenId::from("token-1"),
            agent_id: agent.clone(),
            label: "laptop".into(),
            token_prefix: "mast_ag_abcd".into(),
            token_hash: secret_bytes(),
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: NOW,
        },
        grant: Grant {
            id: grant.clone(),
            agent_id: agent.clone(),
            service_id: service.clone(),
            unknown_tool_action: UnknownToolAction::Ask,
            max_pending_approvals: 5,
            deny_cooldown_seconds: 60,
            granted_by_user_id: user.clone(),
            expires_at: None,
            revoked_at: None,
            created_at: NOW,
            updated_at: NOW,
        },
        rule: PolicyRule {
            id: PolicyRuleId::from("rule-1"),
            grant_id: grant.clone(),
            capability: "list_*".into(),
            effect: PolicyEffect::Allow,
            approval_mode: mast_core::ApprovalMode::Any,
            constraints_json: json!({ "equals": SECRET }).to_string(),
            priority: 0,
            created_at: NOW,
            updated_at: NOW,
        },
        credential: CredentialId::from("credential-1"),
        lease: LeaseId::from("lease-1"),
        approval: ApprovalRequest {
            id: approval.clone(),
            grant_id: grant,
            agent_id: agent.clone(),
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
            service_id: service,
            approver_user_id: UserId::from("owner-1"),
            capability: "delete_zone".into(),
            call_hash: vec![0xab, 0x01],
            sanitized_args_json: "{}".into(),
            full_args_enc: Some(SecretBytes::new(secret_bytes())),
            approval_mode: mast_core::ApprovalMode::Any,
            approval_proof_enc: None,
            status: ApprovalStatus::Pending,
            decision_scope: None,
            decided_by_user_id: None,
            decided_at: None,
            consumed_at: None,
            expires_at: NOW + 1,
            created_at: NOW,
        },
        action_token: ApprovalActionToken {
            id: ApprovalActionTokenId::from("action-1"),
            token_hash: secret_bytes(),
            approval_request_id: approval,
            user_id: user.clone(),
            action: QuickDecisionAction::ApproveOnce,
            call_hash: secret_bytes(),
            expires_at: NOW,
            used_at: None,
            created_at: NOW,
        },
        bundle: Bundle {
            id: BundleId::from("bundle-1"),
            owner_user_id: user.clone(),
            slug: "ops".into(),
            display_name: "Ops".into(),
            description: SECRET.into(),
            created_at: NOW,
            updated_at: NOW,
        },
        passkey: UserPasskey {
            id: PasskeyId::from("passkey-1"),
            user_id: user.clone(),
            label: "phone".into(),
            credential_id: secret_bytes(),
            cose_alg: -7,
            passkey_json: SECRET.into(),
            last_used_at: None,
            created_at: NOW,
        },
        channel: NotificationChannel {
            id: NotificationChannelId::from("channel-1"),
            user_id: user.clone(),
            kind: NotificationChannelKind::Ntfy,
            display_name: SECRET.into(),
            config_enc: secret_bytes(),
            enabled: true,
            created_at: NOW,
            updated_at: NOW,
        },
        member: VaultMember {
            vault_id: vault,
            user_id: UserId::from("user-2"),
            role: VaultMemberRole::Editor,
            added_by_user_id: None,
            created_at: NOW,
            updated_at: NOW,
        },
        invite: UserInvite {
            id: UserInviteId::from("invite-1"),
            email: Some(SECRET.into()),
            role: UserRole::Member,
            token_hash: secret_bytes(),
            created_by_user_id: user.clone(),
            accepted_by_user_id: None,
            expires_at: NOW + 2,
            accepted_at: None,
            created_at: NOW,
        },
        client: InboundOAuthClient {
            id: InboundOAuthClientId::from("row-1"),
            client_id: "client-1".into(),
            client_name: "Editor".into(),
            redirect_uris_json: SECRET.into(),
            client_kind: InboundOAuthClientKind::Dcr,
            cached_until: None,
            created_at: NOW,
        },
        code: InboundOAuthCode {
            code_hash: secret_bytes(),
            client_id: "client-1".into(),
            client_name: "Editor".into(),
            agent_id: agent,
            user_id: user,
            redirect_uri: SECRET.into(),
            code_challenge: SECRET.into(),
            expires_at: NOW,
            created_at: NOW,
        },
        session: SessionId::from("session-1"),
        record: CallRecord {
            matched_rule: Some(PolicyRuleId::from("rule-1")),
            ..CallRecord::undecided(
                "list_zones",
                &json!({ "limit": 5 }),
                AuditRedactionMode::TruncatedScrubbed,
            )
        },
        capability: Scrubbed::capability("delete_zone"),
        changes: CatalogChanges {
            added: vec!["a".into()],
            removed: vec![],
            changed: vec!["b".into()],
            truncated: false,
        },
    }
}

/// Who an Audit Event is attributed to and what it is about.
#[derive(Clone, Debug, Default, PartialEq)]
struct Scope {
    actor: Option<(&'static str, Option<&'static str>)>,
    token: Option<(&'static str, Option<&'static str>, Option<&'static str>)>,
    owner: Option<&'static str>,
    vault: Option<&'static str>,
    service: Option<&'static str>,
    credential: Option<&'static str>,
    capability: Option<&'static str>,
}

/// A User acting for themselves.
fn user() -> Scope {
    Scope {
        actor: Some(("user", Some("user-1"))),
        owner: Some("user-1"),
        ..Scope::default()
    }
}

/// An admin acting on someone else.
fn admin() -> Scope {
    Scope {
        actor: Some(("user", Some("user-2"))),
        owner: Some("user-2"),
        ..Scope::default()
    }
}

/// An Agent calling the Service, which belongs to the Vault owner.
fn agent() -> Scope {
    Scope {
        actor: Some(("agent", Some("agent-1"))),
        owner: Some("owner-1"),
        vault: Some("vault-1"),
        service: Some("service-1"),
        ..Scope::default()
    }
}

/// A User deciding an Approval Request on a Vault that may be someone else's.
fn approver() -> Scope {
    Scope {
        actor: Some(("user", Some("user-1"))),
        capability: Some("delete_zone"),
        ..agent()
    }
}

impl Scope {
    fn vault(self) -> Self {
        Self {
            vault: Some("vault-1"),
            ..self
        }
    }

    fn service(self) -> Self {
        Self {
            service: Some("service-1"),
            ..self.vault()
        }
    }

    fn credential(self) -> Self {
        Self {
            credential: Some("credential-1"),
            ..self
        }
    }

    fn capability(self, capability: &'static str) -> Self {
        Self {
            capability: Some(capability),
            ..self
        }
    }

    fn token(self) -> Self {
        Self {
            token: Some(("token-1", Some("mast_ag_abcd"), Some("laptop"))),
            ..self
        }
    }
}

type Row = (&'static str, AuditDecision, &'static str, Scope, Value);

#[track_caller]
fn assert_row(record: AuditRecord<'_>, (event_type, decision, reason, scope, meta): Row) {
    let shown = format!("{record:?}");
    assert!(!shown.contains(SECRET), "{shown}");
    let event = record.at(NOW);
    assert_eq!(event.event_type, event_type);
    assert_eq!(event.occurred_at, NOW);
    assert_eq!(event.decision, decision, "{event_type}");
    assert_eq!(event.reason, reason, "{event_type}");
    let (kind, actor) = scope.actor.expect("every row names an actor kind");
    assert_eq!(event.actor_kind.as_str(), kind, "{event_type}");
    assert_eq!(event.actor_id.as_deref(), actor, "{event_type}");
    let id = |id: Option<&str>| id.map(str::to_owned);
    let (tok_id, tok_prefix, tok_label) = match scope.token {
        Some((tid, pfx, lbl)) => (Some(tid), pfx, lbl),
        None => (None, None, None),
    };
    assert_eq!(
        [
            event.agent_token_id.as_ref().map(ToString::to_string),
            event.agent_token_prefix.clone(),
            event.agent_token_label.clone(),
        ],
        [id(tok_id), id(tok_prefix), id(tok_label)],
        "{event_type}"
    );
    assert_eq!(
        [
            event.owner_user_id.as_ref().map(ToString::to_string),
            event.vault_id.as_ref().map(ToString::to_string),
            event.service_id.as_ref().map(ToString::to_string),
            event.credential_id.as_ref().map(ToString::to_string),
            event.capability.clone(),
        ],
        [
            id(scope.owner),
            id(scope.vault),
            id(scope.service),
            id(scope.credential),
            id(scope.capability),
        ],
        "{event_type}"
    );
    let stored: Value = serde_json::from_str(&event.sanitized_meta_json).unwrap();
    assert_eq!(stored, meta, "{event_type}");
    assert_eq!(
        event.sanitized_meta_json,
        canonical_json_string(&meta),
        "{event_type} is not rendered deterministically"
    );
    assert!(!format!("{event:?}").contains(SECRET), "{event_type}");
}

/// Names every variant, and fails to compile if one is missing.
macro_rules! variants {
    ($($variant:ident)*) => {
        const VARIANTS: &[&str] = &[$(stringify!($variant)),*];

        fn variant(record: &AuditRecord<'_>) -> &'static str {
            match record {
                $(AuditRecord::$variant { .. } => stringify!($variant),)*
            }
        }
    };
}

variants! {
    SetupCompleted UserPqKeyCreated LoggedIn OidcLoggedIn PasswordLoginDenied
    PasswordOnlyLoginDenied OidcLoginDenied AgentTokenDenied StepUpVerified StepUpFailed
    PasswordChanged PasswordChangeFailed PasskeyRegistered PasskeyDeleted CliLoginApproved
    AuditArchived AuditCheckpointSigned CliLoginDenied MfaEnrolled MfaDisabled MfaDisabledOffline UserMfaResetByAdmin MfaVerified MfaFailed MfaLockedOut MfaPolicyUpdated
    RecoveryCodeUsed RecoveryCodesRegenerated InviteCreated InviteDeleted UserRegistered UserUpdated
    AgentCreated AgentUpdated AgentDeleted AgentTokenCreated AgentTokenRevoked VaultCreated VaultUpdated
    VaultDeleted VaultLocked VaultUnlocked VaultUnlockFailed VaultUnlockedForApproval
    VaultUnlockFailedForApproval VaultPanicLocked VaultKeyRotated RecoveryKitExported
    RecoveryKitExportedOffline VaultRecovered
    VaultMemberAdded VaultMemberUpdated VaultMemberRemoved ServiceCreated ServiceUpdated
    ServiceDeleted ServiceOAuthConnected ServiceToolsSynced CredentialRotated GrantCreated
    GrantEdited GrantDeleted BundleCreated BundleUpdated BundleDeleted ChannelCreated
    ChannelUpdated ChannelDeleted ChannelDeliveryFailed InboundClientRegistered InboundClientAuthorized
    InboundTokenIssued ApprovalRequested ApprovalArgsTooLarge ApprovalCooldownBlocked
    ApprovalRateLimited ApprovalDecided QuickDecisionDenied CapabilityDecided CallTokenDenied
    CheckoutRefused McpToolsListed McpResourcesListed McpPromptsListed McpServiceDisabled BundleToolsListed
    BundleCallDenied HttpProxyCalled HttpProxyServiceDisabled HttpProxyPassedThrough
    SshCertSigned
}

fn check(seen: &mut BTreeSet<&'static str>, record: AuditRecord<'_>, row: Row) {
    seen.insert(variant(&record));
    assert_row(record, row);
}

use AuditDecision::{Allow, Ask, Deny, Error, Info};

#[test]
fn every_variant_is_stored_under_its_canonical_name_decision_and_metadata() {
    let w = world();
    let mut seen = BTreeSet::new();
    let seen = &mut seen;
    users(&w, seen);
    second_factors(&w, seen);
    management(&w, seen);
    vaults(&w, seen);
    offline(&w, seen);
    services_and_grants(&w, seen);
    approvals(&w, seen);
    calls(&w, seen);
    let missing: Vec<_> = VARIANTS.iter().filter(|v| !seen.contains(*v)).collect();
    assert!(missing.is_empty(), "no expected row for {missing:?}");
}

fn users(w: &World, seen: &mut BTreeSet<&'static str>) {
    let id = &w.user.id;
    check(
        seen,
        AuditRecord::SetupCompleted {
            admin: &w.user,
            vault: &w.vault,
        },
        (
            "auth.setup",
            Info,
            "initial admin user created",
            user().vault(),
            json!({ "username": "alice", "default_vault": "personal" }),
        ),
    );
    check(
        seen,
        AuditRecord::UserPqKeyCreated { user: id },
        (
            "auth.pq_key_created",
            Info,
            "hybrid ML-KEM-768 + X25519 user keypair created",
            user(),
            json!({ "suite_id": CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1.as_str() }),
        ),
    );
    for (method, reason, stored) in [
        (LoginMethod::Password, "password login", "password"),
        (LoginMethod::Passkey, "passkey login", "passkey"),
        (
            LoginMethod::PasswordAndCode(MfaFactor::Totp),
            "password + MFA login",
            "password+totp",
        ),
        (
            LoginMethod::PasswordAndCode(MfaFactor::RecoveryCode),
            "password + MFA login",
            "password+recovery_code",
        ),
        (
            LoginMethod::PasswordAndPasskey,
            "password + Passkey login",
            "password+passkey",
        ),
    ] {
        check(
            seen,
            AuditRecord::LoggedIn { user: id, method },
            (
                "auth.login",
                Info,
                reason,
                user(),
                json!({ "method": stored }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::OidcLoggedIn {
            user: id,
            provider: &OidcProviderId::from_config("corp"),
        },
        (
            "auth.oidc_login",
            Info,
            "OIDC SSO login",
            user(),
            json!({ "method": "oidc", "provider": "corp" }),
        ),
    );
    let nobody = |kind| Scope {
        actor: Some((kind, None)),
        ..Scope::default()
    };
    for (known, scope) in [(Some(id), user()), (None, nobody("user"))] {
        check(
            seen,
            AuditRecord::PasswordLoginDenied { user: known },
            (
                "auth.denied",
                Deny,
                "invalid username or password",
                scope,
                json!({ "method": "password" }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::PasswordOnlyLoginDenied { user: id },
        (
            "auth.denied",
            Deny,
            "password-only login disabled by account policy",
            user(),
            json!({ "method": "password", "reason": "require_strong_auth" }),
        ),
    );
    check(
        seen,
        AuditRecord::OidcLoginDenied {
            provider: &OidcProviderId::from_config("corp"),
            reason: "OIDC code exchange failed",
        },
        (
            "auth.denied",
            Deny,
            "OIDC code exchange failed",
            nobody("user"),
            json!({ "method": "oidc", "provider": "corp" }),
        ),
    );
    let known_agent = Scope {
        actor: Some(("agent", Some("agent-1"))),
        owner: Some("user-1"),
        ..Scope::default()
    };
    let token_attr = w.token.attribution();
    for (agent, token, scope) in [
        (
            Some(&w.agent.id),
            Some(&token_attr),
            known_agent.clone().token(),
        ),
        (Some(&w.agent.id), None, known_agent),
        (None, None, nobody("agent")),
    ] {
        check(
            seen,
            AuditRecord::AgentTokenDenied {
                agent,
                token,
                owner: agent.map(|_| id),
                route: AgentRoute::McpService,
                reason: "token expired",
            },
            (
                "auth.denied",
                Deny,
                "token expired",
                scope,
                json!({ "path": "/mcp/{vault}/{service}" }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::StepUpVerified { user: id },
        (
            "auth.step_up",
            Info,
            "TOTP step-up verified",
            user(),
            json!({ "method": "totp" }),
        ),
    );
    for (method, reason, stored) in [
        (
            StepUpChallenge::Password,
            "password step-up failed",
            "password",
        ),
        (StepUpChallenge::Totp, "TOTP step-up failed", "totp"),
    ] {
        check(
            seen,
            AuditRecord::StepUpFailed { user: id, method },
            (
                "auth.step_up_failed",
                Deny,
                reason,
                user(),
                json!({ "method": stored }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::PasswordChanged {
            user: id,
            pq_key_created: true,
        },
        (
            "auth.password_changed",
            Info,
            "account password changed; other sessions revoked",
            user(),
            json!({ "pq_key_created": true }),
        ),
    );
    check(
        seen,
        AuditRecord::PasswordChangeFailed { user: id },
        (
            "auth.password_change_failed",
            Deny,
            "current password was wrong",
            user(),
            json!({}),
        ),
    );
    check(
        seen,
        AuditRecord::PasskeyRegistered {
            passkey: &w.passkey,
        },
        (
            "auth.passkey_registered",
            Info,
            "passkey registered",
            user(),
            json!({ "passkey_id": "passkey-1", "label": "phone", "cose_alg": -7 }),
        ),
    );
    check(
        seen,
        AuditRecord::PasskeyDeleted {
            user: id,
            passkey: &w.passkey.id,
        },
        (
            "auth.passkey_deleted",
            Info,
            "passkey deleted",
            user(),
            json!({ "passkey_id": "passkey-1" }),
        ),
    );
    check(
        seen,
        AuditRecord::CliLoginApproved {
            user: id,
            session: &w.session,
            label: Some("laptop"),
            step_up_method: Some(StepUpMethod::Totp),
        },
        (
            "cli_login_approved",
            Allow,
            "CLI login approved in the browser",
            user(),
            json!({ "session_id": "session-1", "label": "laptop", "step_up_method": "totp" }),
        ),
    );
    check(
        seen,
        AuditRecord::CliLoginDenied {
            user: id,
            label: None,
        },
        (
            "cli_login_denied",
            Deny,
            "CLI login denied in the browser",
            user(),
            json!({ "label": null }),
        ),
    );
}

fn second_factors(w: &World, seen: &mut BTreeSet<&'static str>) {
    let id = &w.user.id;
    check(
        seen,
        AuditRecord::MfaEnrolled {
            user: id,
            recovery_codes_issued: 10,
        },
        (
            "mfa.enrolled",
            Info,
            "TOTP 2FA enabled, recovery codes issued, and other sessions revoked",
            user(),
            json!({ "recovery_codes_issued": 10 }),
        ),
    );
    check(
        seen,
        AuditRecord::MfaDisabled {
            user: id,
            verified_by: MfaFactor::RecoveryCode,
        },
        (
            "mfa.disabled",
            Info,
            "TOTP 2FA disabled and recovery codes revoked",
            user(),
            json!({ "verified_by": "recovery_code" }),
        ),
    );
    for (by, reason, meta) in [
        (
            MfaVerification::Totp {
                recovery_codes_remaining: 9,
            },
            "TOTP code verified at login",
            json!({ "factor": "totp", "recovery_codes_remaining": 9 }),
        ),
        (
            MfaVerification::Passkey,
            "Passkey verified as second factor at login",
            json!({ "factor": "passkey" }),
        ),
    ] {
        check(
            seen,
            AuditRecord::MfaVerified { user: id, by },
            ("mfa.verified", Info, reason, user(), meta),
        );
    }
    for (spent_on, reason, meta) in [
        (
            RecoveryCodeUse::Login {
                recovery_codes_remaining: 8,
            },
            "single-use MFA recovery code consumed at login",
            json!({ "factor": "recovery_code", "recovery_codes_remaining": 8 }),
        ),
        (
            RecoveryCodeUse::DisableMfa,
            "single-use MFA recovery code consumed to disable 2FA",
            json!({ "flow": "disable" }),
        ),
        (
            RecoveryCodeUse::RegenerateCodes,
            "single-use MFA recovery code consumed to regenerate recovery codes",
            json!({ "flow": "regenerate_recovery_codes" }),
        ),
    ] {
        check(
            seen,
            AuditRecord::RecoveryCodeUsed { user: id, spent_on },
            ("mfa.recovery_code_used", Info, reason, user(), meta),
        );
    }
    let refused = |factor| MfaFailure::LoginRefused {
        reason: "invalid MFA verification code",
        attempts_remaining: 4,
        factor,
    };
    for (failure, reason, meta) in [
        (
            refused(LoginFactor::Code),
            "invalid MFA verification code",
            json!({ "flow": "login", "challenge_attempts_remaining": 4 }),
        ),
        (
            refused(LoginFactor::Passkey),
            "invalid MFA verification code",
            json!({
                "flow": "login", "challenge_attempts_remaining": 4, "method": "passkey",
            }),
        ),
        (
            MfaFailure::LoginLockedOut,
            "MFA login blocked by temporary lockout",
            json!({ "flow": "login", "locked_out": true }),
        ),
        (
            MfaFailure::Enroll,
            "invalid TOTP code during enrollment confirmation",
            json!({ "flow": "enroll" }),
        ),
        (
            MfaFailure::Disable,
            "invalid MFA code while disabling 2FA",
            json!({ "flow": "disable" }),
        ),
        (
            MfaFailure::RegenerateCodes,
            "invalid MFA code while regenerating recovery codes",
            json!({ "flow": "regenerate_recovery_codes" }),
        ),
    ] {
        check(
            seen,
            AuditRecord::MfaFailed { user: id, failure },
            ("mfa.failed", Deny, reason, user(), meta),
        );
    }
    check(
        seen,
        AuditRecord::MfaLockedOut {
            user: id,
            failed_attempts: 5,
            locked_until: NOW,
        },
        (
            "mfa.lockout",
            Deny,
            "TOTP/recovery verification temporarily locked after repeated failures",
            user(),
            json!({ "failed_attempts": 5, "locked_until": NOW }),
        ),
    );
    for (required, reason) in [
        (true, "password-only login disabled; strong auth required"),
        (false, "password-only login policy disabled"),
    ] {
        check(
            seen,
            AuditRecord::MfaPolicyUpdated {
                user: id,
                require_strong_auth: required,
            },
            (
                "mfa.policy_updated",
                Info,
                reason,
                user(),
                json!({ "require_strong_auth": required }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::RecoveryCodesRegenerated {
            user: id,
            recovery_codes_issued: 10,
            verified_by: MfaFactor::Totp,
        },
        (
            "mfa.recovery_codes_regenerated",
            Info,
            "MFA recovery codes regenerated",
            user(),
            json!({ "recovery_codes_issued": 10, "verified_by": "totp" }),
        ),
    );
}

fn management(w: &World, seen: &mut BTreeSet<&'static str>) {
    let actor = &w.user.id;
    check(
        seen,
        AuditRecord::InviteCreated { invite: &w.invite },
        (
            "user.invite_created",
            Info,
            "user invite created",
            user(),
            json!({ "invite_id": "invite-1", "role": "member", "expires_at": NOW + 2 }),
        ),
    );
    check(
        seen,
        AuditRecord::InviteDeleted {
            actor,
            invite: &w.invite.id,
        },
        (
            "user.invite_deleted",
            Info,
            "user invite deleted",
            user(),
            json!({ "invite_id": "invite-1" }),
        ),
    );
    check(
        seen,
        AuditRecord::UserRegistered {
            user: &w.user,
            vault: &w.vault.id,
            invite: &w.invite.id,
        },
        (
            "user.registered",
            Info,
            "user registered via invite",
            user().vault(),
            json!({ "invite_id": "invite-1", "username": "alice", "role": "admin" }),
        ),
    );
    check(
        seen,
        AuditRecord::UserUpdated {
            actor: &w.target,
            target: &w.user,
            profile_changed: false,
            role_changed: true,
            disabled_changed: false,
        },
        (
            "user.updated",
            Info,
            "user updated by an admin",
            admin(),
            json!({
                "user_id": "user-1", "username": "alice", "profile_changed": false, "role": "admin",
                "role_changed": true, "disabled": false, "disabled_changed": false,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::UserMfaResetByAdmin {
            actor: &w.target,
            target: &w.user,
            changed: true,
        },
        (
            "mfa.reset_by_admin",
            Info,
            "2FA and strong-auth login policy reset by an admin",
            admin(),
            json!({ "user_id": "user-1", "username": "alice", "changed": true }),
        ),
    );
    let (agent, token) = (&w.agent, &w.token);
    let slug = json!({ "agent_id": "agent-1", "slug": "harness" });
    check(
        seen,
        AuditRecord::AgentCreated { actor, agent },
        ("agent.created", Info, "agent created", user(), slug.clone()),
    );
    check(
        seen,
        AuditRecord::AgentUpdated {
            actor,
            agent,
            disabled_changed: true,
        },
        (
            "agent.updated",
            Info,
            "agent updated",
            user(),
            json!({
                "agent_id": "agent-1", "slug": "harness",
                "disabled": false, "disabled_changed": true,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::AgentDeleted { actor, agent },
        ("agent.deleted", Info, "agent deleted", user(), slug),
    );
    let minted = json!({
        "agent_id": "agent-1", "token_id": "token-1", "token_prefix": "mast_ag_abcd",
    });
    check(
        seen,
        AuditRecord::AgentTokenCreated { actor, token },
        (
            "agent.token_created",
            Info,
            "agent token minted",
            user(),
            minted.clone(),
        ),
    );
    check(
        seen,
        AuditRecord::AgentTokenRevoked { actor, token },
        (
            "agent.token_revoked",
            Info,
            "agent token revoked",
            user(),
            minted,
        ),
    );
    let bundle = &w.bundle;
    check(
        seen,
        AuditRecord::BundleCreated {
            bundle,
            service_count: 2,
        },
        (
            "bundle.created",
            Info,
            "bundle created",
            user(),
            json!({ "bundle_id": "bundle-1", "slug": "ops", "service_count": 2 }),
        ),
    );
    check(
        seen,
        AuditRecord::BundleUpdated {
            bundle,
            services_replaced: true,
        },
        (
            "bundle.updated",
            Info,
            "bundle updated",
            user(),
            json!({ "bundle_id": "bundle-1", "services_replaced": true }),
        ),
    );
    check(
        seen,
        AuditRecord::BundleDeleted { bundle },
        (
            "bundle.deleted",
            Info,
            "bundle deleted",
            user(),
            json!({ "bundle_id": "bundle-1", "slug": "ops" }),
        ),
    );
    check(
        seen,
        AuditRecord::ChannelCreated {
            channel: &w.channel,
            target: &ChannelTargetPreview::ntfy(
                &format!("https://user:{SECRET}@ntfy.example/{SECRET}"),
                &format!("abc{SECRET}"),
            ),
            allow_quick_actions: true,
            allowed_cidrs: &[
                "192.0.2.7/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
            allow_loopback: false,
        },
        (
            "notification.channel_created",
            Info,
            "notification channel created",
            user(),
            json!({
                "channel_id": "channel-1",
                "kind": "ntfy",
                "target": "ntfy https://ntfy.example/abc…",
                "allow_quick_actions": true,
                "allowed_cidrs": ["192.0.2.7/24", "2001:db8::/32"],
                "allow_loopback": false,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::ChannelUpdated {
            channel: &w.channel,
            target: &ChannelTargetPreview::ntfy(
                &format!("https://user:{SECRET}@ntfy.example/{SECRET}"),
                &format!("abc{SECRET}"),
            ),
            allow_quick_actions: false,
            allowed_cidrs: &["192.0.2.7/24".parse().unwrap()],
            allow_loopback: true,
            secret_updated: true,
        },
        (
            "notification.channel_updated",
            Info,
            "notification channel updated",
            user(),
            json!({
                "channel_id": "channel-1",
                "kind": "ntfy",
                "enabled": true,
                "target": "ntfy https://ntfy.example/abc…",
                "allow_quick_actions": false,
                "allowed_cidrs": ["192.0.2.7/24"],
                "allow_loopback": true,
                "secret_updated": true,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::ChannelDeleted {
            channel: &w.channel,
        },
        (
            "notification.channel_deleted",
            Info,
            "notification channel deleted",
            user(),
            json!({ "channel_id": "channel-1" }),
        ),
    );
    check(
        seen,
        AuditRecord::ChannelDeliveryFailed {
            recipient: actor,
            channel: &w.channel.id,
            approval: &w.approval.id,
            failure: NotificationFailure::Refused(500),
        },
        (
            "notification.delivery_failed",
            Error,
            "approval alert delivery failed",
            Scope {
                actor: Some(("system", None)),
                ..user()
            },
            json!({
                "channel_id": "channel-1", "approval_id": "approval-1",
                "detail": "receiver responded with HTTP 500",
            }),
        ),
    );
    check(
        seen,
        AuditRecord::InboundClientRegistered { client: &w.client },
        (
            "oauth.inbound_client_registered",
            Info,
            "inbound OAuth client registered",
            Scope {
                actor: Some(("system", None)),
                ..Scope::default()
            },
            json!({ "client_id": "client-1", "client_name": "Editor" }),
        ),
    );
    check(
        seen,
        AuditRecord::InboundClientAuthorized {
            code: &w.code,
            client_kind: InboundOAuthClientKind::Cimd,
        },
        (
            "oauth.inbound_authorized",
            Info,
            "inbound OAuth client authorized for Agent",
            user(),
            json!({
                "client_id": "client-1",
                "client_name": "Editor",
                "client_kind": "cimd",
                "agent_id": "agent-1",
            }),
        ),
    );
    check(
        seen,
        AuditRecord::InboundTokenIssued {
            code: &w.code,
            token,
        },
        (
            "oauth.inbound_token_issued",
            Info,
            "inbound OAuth Agent token issued",
            user(),
            json!({
                "client_id": "client-1",
                "agent_id": "agent-1",
                "token_id": "token-1",
                "token_prefix": "mast_ag_abcd",
            }),
        ),
    );
}

fn vaults(w: &World, seen: &mut BTreeSet<&'static str>) {
    let (actor, vault) = (&w.user.id, &w.vault);
    let slug = json!({ "slug": "personal" });
    let on_vault = || user().vault();
    check(
        seen,
        AuditRecord::VaultCreated {
            actor,
            vault,
            member_pq_wrapped: true,
        },
        (
            "vault.created",
            Info,
            "vault created",
            on_vault(),
            json!({
                "slug": "personal",
                "lock_policy": "ram_locked",
                "unmatched_host_policy": "deny",
                "member_pq_wrapped": true,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultUpdated { actor, vault },
        (
            "vault.updated",
            Info,
            "vault settings updated",
            on_vault(),
            json!({ "auto_lock_seconds": 900, "unmatched_host_policy": "deny" }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultDeleted { actor, vault },
        (
            "vault.deleted",
            Info,
            "vault deleted",
            on_vault(),
            slug.clone(),
        ),
    );
    check(
        seen,
        AuditRecord::VaultLocked { actor, vault },
        (
            "vault.locked",
            Info,
            "vault locked by user",
            on_vault(),
            slug.clone(),
        ),
    );
    check(
        seen,
        AuditRecord::VaultUnlocked { actor, vault },
        (
            "vault.unlocked",
            Info,
            "vault unlocked by user",
            on_vault(),
            json!({ "slug": "personal", "lock_policy": "ram_locked" }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultUnlockFailed { actor, vault },
        (
            "vault.unlock_failed",
            Deny,
            "vault unlock failed",
            on_vault(),
            slug,
        ),
    );
    check(
        seen,
        AuditRecord::VaultPanicLocked {
            actor,
            locked: std::slice::from_ref(&vault.id),
        },
        (
            "vault.panic_lock",
            Info,
            "panic lock",
            user(),
            json!({ "locked_vault_ids": ["vault-1"] }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultKeyRotated {
            actor,
            vault: &vault.id,
            kek_version: 2,
            reencrypted_credentials: 3,
            wrapper_count: 4,
        },
        (
            "vault.key_rotated",
            Info,
            "vault key rotated",
            on_vault(),
            json!({ "kek_version": 2, "reencrypted_credentials": 3, "wrapper_count": 4 }),
        ),
    );
    check(
        seen,
        AuditRecord::RecoveryKitExported {
            actor,
            vault: &vault.id,
            generated_keypair: false,
        },
        (
            "vault.recovery_kit_exported",
            Info,
            "hybrid ML-KEM-768 + X25519 recovery kit exported",
            on_vault(),
            json!({
                "suite_id": CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1.as_str(),
                "generated_keypair": false,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultMemberAdded {
            actor,
            member: &w.member,
            pq_wrapped: true,
        },
        (
            "vault.member_added",
            Info,
            "vault member added",
            on_vault(),
            json!({ "user_id": "user-2", "role": "editor", "pq_wrapped": true }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultMemberUpdated {
            actor,
            member: &w.member,
            previous: VaultMemberRole::Member,
        },
        (
            "vault.member_updated",
            Info,
            "vault member role changed",
            on_vault(),
            json!({ "user_id": "user-2", "from": "member", "role": "editor" }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultMemberRemoved {
            actor,
            vault: &vault.id,
            member: &w.target,
        },
        (
            "vault.member_removed",
            Info,
            "vault member removed",
            on_vault(),
            json!({ "user_id": "user-2" }),
        ),
    );
}

fn offline(w: &World, seen: &mut BTreeSet<&'static str>) {
    check(
        seen,
        AuditRecord::AuditArchived {
            from_seq: 4,
            to_seq: 8,
            archived_count: 5,
            checkpoint_hash_hex: &"ab".repeat(64),
            archive_sha256_hex: &"cd".repeat(32),
        },
        (
            "audit.archived",
            Info,
            "Audit Events archived",
            Scope {
                actor: Some(("system", None)),
                ..Scope::default()
            },
            json!({
                "from_seq": 4, "to_seq": 8, "archived_count": 5,
                "checkpoint_hash_hex": "ab".repeat(64),
                "archive_sha256_hex": "cd".repeat(32),
            }),
        ),
    );
    let live_checkpoint = LiveAuditCheckpoint {
        seq: 12,
        event_hash: vec![0xef; 64],
        signature: AuditCheckpointSignature {
            suite_id: AuditSignatureSuiteId::Ed25519MlDsa65V1,
            key_id: "12".repeat(32),
            public_key: "mast-vk1-example".into(),
            signature: vec![0xaa; 64],
            signed_at: 99,
        },
    };
    check(
        seen,
        AuditRecord::AuditCheckpointSigned {
            actor: &w.user.id,
            checkpoint: &live_checkpoint,
        },
        (
            "audit.checkpoint_signed",
            Info,
            "live Audit Log checkpoint signed",
            user(),
            json!({
                "seq": 12,
                "event_hash_hex": "ef".repeat(64),
                "suite_id": "ed25519-mldsa65-v1",
                "key_id": "12".repeat(32),
            }),
        ),
    );
    let cli = |owner| Scope {
        actor: Some(("system", Some("mast-cli"))),
        owner: Some(owner),
        ..Scope::default()
    };
    check(
        seen,
        AuditRecord::RecoveryKitExportedOffline {
            vault: &w.vault,
            generated_keypair: true,
        },
        (
            "vault.recovery_kit_exported",
            Info,
            "hybrid ML-KEM-768 + X25519 recovery kit exported (CLI)",
            cli("owner-1").vault(),
            json!({
                "suite_id": CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1.as_str(),
                "generated_keypair": true,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::VaultRecovered {
            vault: &w.vault,
            wrapper_kind: WrapperKind::MasterPassword,
            verified_credentials: 3,
        },
        (
            "vault.recovered",
            Info,
            "vault key restored from hybrid PQ recovery kit (CLI)",
            cli("owner-1").vault(),
            json!({ "wrapper_kind": "master_password", "verified_credentials": 3 }),
        ),
    );
    check(
        seen,
        AuditRecord::MfaDisabledOffline {
            user: &w.user,
            changed: true,
        },
        (
            "mfa.disabled_offline",
            Info,
            "2FA and strong-auth login policy disabled offline (CLI break-glass)",
            cli("user-1"),
            json!({ "username": "alice", "changed": true }),
        ),
    );
}

fn services_and_grants(w: &World, seen: &mut BTreeSet<&'static str>) {
    let (actor, service, grant) = (&w.user.id, &w.service, &w.grant);
    let on_service = || user().service();
    check(
        seen,
        AuditRecord::ServiceCreated {
            actor,
            service,
            ssh_ca_generated: false,
        },
        (
            "service.created",
            Info,
            "service created",
            on_service(),
            json!({
                "slug": "dns",
                "service_kind": "mcp_remote",
                "auth_mode": "static_bearer",
                "ssh_ca_generated": false,
            }),
        ),
    );
    for (invalidated, reason) in [
        (false, "service updated"),
        (
            true,
            "service endpoint or OAuth client changed; bound credentials invalidated",
        ),
    ] {
        check(
            seen,
            AuditRecord::ServiceUpdated {
                actor,
                service,
                credentials_invalidated: invalidated,
                proxy_config_updated: true,
                oauth_client_updated: false,
            },
            (
                "service.updated",
                Info,
                reason,
                on_service(),
                json!({
                    "enabled": true,
                    "credentials_invalidated": invalidated,
                    "proxy_config_updated": true,
                    "oauth_client_updated": false,
                }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::ServiceDeleted { actor, service },
        (
            "service.deleted",
            Info,
            "service deleted",
            on_service(),
            json!({ "slug": "dns" }),
        ),
    );
    for (via, reason) in [
        (
            OAuthCallback::PasteRedirect,
            "upstream OAuth 2.1 connected (paste redirect)",
        ),
        (
            OAuthCallback::Server,
            "upstream OAuth 2.1 connected (server callback)",
        ),
    ] {
        check(
            seen,
            AuditRecord::ServiceOAuthConnected {
                actor,
                service,
                credential: &w.credential,
                tools_discovered: 7,
                via,
            },
            (
                "service.oauth_connected",
                Info,
                reason,
                on_service(),
                json!({ "credential_id": "credential-1", "tools_discovered": 7 }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::ServiceToolsSynced {
            actor,
            service,
            tool_count: 3,
            changes: &w.changes,
        },
        (
            "service.tools_synced",
            Info,
            "upstream tool catalog synced",
            on_service(),
            json!({
                "tool_count": 3,
                "changes": {
                    "added": ["a"], "removed": [], "changed": ["b"], "truncated": false,
                },
            }),
        ),
    );
    check(
        seen,
        AuditRecord::CredentialRotated {
            actor,
            service,
            rotated: &[
                RotatedCredential::StaticSecret,
                RotatedCredential::GenericLogin,
                RotatedCredential::SshCa,
            ],
        },
        (
            "credential.rotated",
            Info,
            "service credential rotated",
            on_service(),
            json!({ "rotated": ["static_secret", "generic_login", "ssh_ca"] }),
        ),
    );
    let rules = std::slice::from_ref(&w.rule);
    let policy = json!({
        "grant_id": "grant-1",
        "agent_id": "agent-1",
        "unknown_tool_action": "ask",
        "max_pending_approvals": 5,
        "deny_cooldown_seconds": 60,
        "revoked": false,
    });
    let with = |extra: Value| {
        let mut meta = policy.clone();
        let extra = extra.as_object().unwrap().clone();
        meta.as_object_mut().unwrap().extend(extra);
        meta
    };
    let audited = json!([{ "capability": "list_*", "effect": "allow" }]);
    check(
        seen,
        AuditRecord::GrantCreated {
            grant,
            vault: &w.vault.id,
            cross_user: true,
            rules,
        },
        (
            "grant.created",
            Info,
            "grant created",
            on_service(),
            with(json!({ "cross_user": true, "rule_count": 1, "rules": audited })),
        ),
    );
    let revoked = Grant {
        revoked_at: Some(NOW),
        ..grant.clone()
    };
    let is_revoked = with(json!({ "revoked": true }));
    for (edit, before, after, new_rules, event_type, reason, meta) in [
        (
            GrantEdit::Settings,
            grant,
            grant,
            None,
            "grant.updated",
            "grant updated",
            policy.clone(),
        ),
        (
            GrantEdit::Settings,
            grant,
            &revoked,
            None,
            "grant.updated",
            "grant revoked",
            is_revoked,
        ),
        (
            GrantEdit::Rules,
            &revoked,
            grant,
            None,
            "grant.rules_replaced",
            "grant restored",
            policy.clone(),
        ),
        (
            GrantEdit::Rules,
            grant,
            grant,
            Some(rules),
            "grant.rules_replaced",
            "policy rules replaced",
            with(json!({ "rules": audited })),
        ),
    ] {
        check(
            seen,
            AuditRecord::GrantEdited {
                actor,
                edit,
                before,
                after,
                vault: &w.vault.id,
                new_rules,
            },
            (event_type, Info, reason, on_service(), meta),
        );
    }
    for (vault, scope) in [
        (Some(&w.vault.id), on_service()),
        (
            None,
            Scope {
                vault: None,
                ..on_service()
            },
        ),
    ] {
        check(
            seen,
            AuditRecord::GrantDeleted {
                actor,
                grant,
                vault,
            },
            (
                "grant.deleted",
                Info,
                "grant deleted",
                scope,
                json!({ "grant_id": "grant-1" }),
            ),
        );
    }
}

fn target(w: &World) -> CallTarget<'_> {
    CallTarget {
        agent: &w.agent,
        token: None,
        vault: &w.vault,
        service: &w.service,
    }
}

fn approvals(w: &World, seen: &mut BTreeSet<&'static str>) {
    let (target, capability, grant) = (target(w), &w.capability, &w.grant);
    let (approval, vault) = (&w.approval, &w.vault);
    let by = &w.user.id;
    let asked = || agent().capability("delete_zone");
    check(
        seen,
        AuditRecord::ApprovalRequested { target, approval },
        (
            "approval.requested",
            Ask,
            "approval required",
            asked(),
            json!({
                "approval_id": "approval-1",
                "grant_id": "grant-1",
                "call_hash": "ab01",
                "expires_at": NOW + 1,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::ApprovalArgsTooLarge {
            target,
            capability,
            grant: &grant.id,
            limit: CallArgsLimit::Depth,
        },
        (
            "approval.args_too_large",
            Deny,
            "arguments are too large for approval",
            asked(),
            json!({ "grant_id": "grant-1", "limit": "nested deeper than 64 levels" }),
        ),
    );
    check(
        seen,
        AuditRecord::ApprovalCooldownBlocked {
            target,
            capability,
            denied: approval,
            cooldown_until: NOW + 3,
        },
        (
            "approval.cooldown_blocked",
            Deny,
            "identical call denied during cooldown",
            asked(),
            json!({
                "grant_id": "grant-1",
                "denied_approval_id": "approval-1",
                "call_hash": "ab01",
                "cooldown_until": NOW + 3,
            }),
        ),
    );
    check(
        seen,
        AuditRecord::ApprovalRateLimited {
            target,
            capability,
            grant,
            pending: 5,
        },
        (
            "approval.rate_limited",
            Deny,
            "too many pending approval requests for grant",
            asked(),
            json!({ "grant_id": "grant-1", "pending": 5, "max_pending_approvals": 5 }),
        ),
    );
    for (approved, via, decision, reason, meta) in [
        (
            Some((DecisionScope::Lease, &w.lease)),
            DecisionVia::Session,
            Allow,
            "approved by vault approver",
            json!({
                "approval_id": "approval-1",
                "grant_id": "grant-1",
                "status": "approved",
                "decision_scope": "lease",
                "lease_id": "lease-1",
                "vault_unlocked": true,
                "via": "session",
            }),
        ),
        (
            None,
            DecisionVia::QuickAction,
            Deny,
            "denied by vault approver",
            json!({
                "approval_id": "approval-1",
                "grant_id": "grant-1",
                "status": "denied",
                "decision_scope": null,
                "lease_id": null,
                "vault_unlocked": false,
                "via": "quick_action",
            }),
        ),
    ] {
        check(
            seen,
            AuditRecord::ApprovalDecided {
                by,
                vault,
                approval,
                approved,
                vault_unlocked: approved.is_some(),
                via,
            },
            ("approval.decided", decision, reason, approver(), meta),
        );
    }
    let about = json!({ "approval_id": "approval-1" });
    check(
        seen,
        AuditRecord::VaultUnlockedForApproval {
            by,
            vault,
            approval,
        },
        (
            "vault.unlocked",
            Info,
            "vault unlocked with password during approval",
            approver(),
            about.clone(),
        ),
    );
    check(
        seen,
        AuditRecord::VaultUnlockFailedForApproval {
            by,
            vault,
            approval,
        },
        (
            "vault.unlock_failed",
            Deny,
            "password unlock failed during approval",
            approver(),
            about,
        ),
    );
    check(
        seen,
        AuditRecord::QuickDecisionDenied {
            token: Some(&w.action_token),
            reason: "user is disabled",
        },
        (
            "approval.quick_decide_denied",
            Deny,
            "user is disabled",
            user(),
            json!({
                "via": "quick_action", "approval_id": "approval-1", "action": "approve_once",
            }),
        ),
    );
    check(
        seen,
        AuditRecord::QuickDecisionDenied {
            token: None,
            reason: "missing or malformed action token",
        },
        (
            "approval.quick_decide_denied",
            Deny,
            "missing or malformed action token",
            Scope {
                actor: Some(("user", None)),
                ..Scope::default()
            },
            json!({ "via": "quick_action", "approval_id": null, "action": null }),
        ),
    );
}

fn calls(w: &World, seen: &mut BTreeSet<&'static str>) {
    let target = target(w);
    let credential = Some(&w.credential);
    let called = || agent().credential().capability("list_zones");
    let meta = json!({
        "arguments": { "limit": 5 },
        "matched_rule_id": "rule-1",
        "lease_id": null,
        "approval_id": null,
    });
    for (kind, event_type) in [
        (CapabilityKind::McpTool, "mcp.tool_call"),
        (CapabilityKind::McpPrompt, "mcp.prompts_get"),
        (CapabilityKind::McpResource, "mcp.resources_read"),
        (
            CapabilityKind::SecretCheckout,
            "secret.break_glass_checkout",
        ),
    ] {
        for (outcome, decision, reason) in [
            (CallOutcome::Allowed, Allow, "Policy allowed"),
            (CallOutcome::Pending, Ask, "Approval pending"),
            (CallOutcome::Denied("Vault locked"), Deny, "Vault locked"),
        ] {
            check(
                seen,
                AuditRecord::CapabilityDecided {
                    kind,
                    target,
                    credential,
                    outcome,
                    record: &w.record,
                },
                (event_type, decision, reason, called(), meta.clone()),
            );
        }
    }
    let failed = CallRecord {
        lease: Some(w.lease.clone()),
        approval: Some(w.approval.id.clone()),
        credential_error: Some("vault_locked"),
        ..w.record.clone()
    };
    check(
        seen,
        AuditRecord::CallTokenDenied {
            target,
            credential,
            reason: "token revoked",
            record: &failed,
        },
        (
            "auth.denied",
            Deny,
            "token revoked",
            called(),
            json!({
                "arguments": { "limit": 5 },
                "matched_rule_id": "rule-1",
                "lease_id": "lease-1",
                "approval_id": "approval-1",
                "credential_error": "vault_locked",
            }),
        ),
    );
    check(
        seen,
        AuditRecord::CheckoutRefused {
            target,
            code: "forbidden",
            record: &w.record,
        },
        (
            "secret.break_glass_checkout",
            Deny,
            "forbidden",
            agent().capability("list_zones"),
            json!({
                "arguments": { "limit": 5 },
                "matched_rule_id": "rule-1",
                "lease_id": null,
                "approval_id": null,
                "reason": "[REDACTED]",
            }),
        ),
    );
    let listed = || agent().credential();
    check(
        seen,
        AuditRecord::McpToolsListed { target, credential },
        (
            "mcp.tools_list",
            Allow,
            "Filtered tool catalog",
            listed(),
            json!({}),
        ),
    );
    for (templates, supported, reason, method) in [
        (false, true, "Resource catalog forwarded", "resources/list"),
        (
            true,
            false,
            "Upstream has no resources",
            "resources/templates/list",
        ),
    ] {
        check(
            seen,
            AuditRecord::McpResourcesListed {
                target,
                credential,
                templates,
                supported,
            },
            (
                "mcp.resources_list",
                Allow,
                reason,
                listed(),
                json!({ "method": method }),
            ),
        );
    }
    for (supported, reason) in [
        (true, "Prompt catalog forwarded"),
        (false, "Upstream has no prompts"),
    ] {
        check(
            seen,
            AuditRecord::McpPromptsListed {
                target,
                credential,
                supported,
            },
            (
                "mcp.prompts_list",
                Allow,
                reason,
                listed(),
                json!({ "method": "prompts/list" }),
            ),
        );
    }
    let in_bundle = || Scope {
        owner: Some("user-1"),
        vault: None,
        service: None,
        ..agent()
    };
    let token_attr = w.token.attribution();
    check(
        seen,
        AuditRecord::McpServiceDisabled {
            target: CallTarget {
                token: Some(&token_attr),
                ..target
            },
        },
        (
            "mcp.service_disabled",
            Deny,
            "Service is disabled",
            agent().token(),
            json!({ "code": "service_disabled" }),
        ),
    );
    check(
        seen,
        AuditRecord::BundleToolsListed {
            agent: &w.agent.id,
            token: Some(&token_attr),
            bundle: &w.bundle,
            tool_count: 4,
        },
        (
            "mcp.bundle_tools_list",
            Allow,
            "Filtered Bundle tool catalog",
            in_bundle().token(),
            json!({ "bundle_id": "bundle-1", "tool_count": 4 }),
        ),
    );
    check(
        seen,
        AuditRecord::BundleCallDenied {
            agent: &w.agent.id,
            token: Some(&token_attr),
            bundle: &w.bundle,
            reason: "Bundle tool not found",
        },
        (
            "mcp.bundle_tool_call",
            Deny,
            "Bundle tool not found",
            in_bundle().token(),
            json!({ "bundle_id": "bundle-1" }),
        ),
    );
    let proxied = || agent().capability("http:proxy");
    let request = &ProxiedRequest::new("POST", &format!("/v1/items?api_key={SECRET}#{SECRET}"));
    for (outcome, decision, reason) in [
        (Ok(()), Allow, "allowed"),
        (Err("conflict"), Deny, "conflict"),
    ] {
        check(
            seen,
            AuditRecord::HttpProxyCalled {
                target,
                request,
                credential,
                outcome,
            },
            (
                "http.proxy_call",
                decision,
                reason,
                proxied().credential(),
                json!({ "method": "POST", "path": "/v1/items" }),
            ),
        );
    }
    check(
        seen,
        AuditRecord::HttpProxyServiceDisabled { target, request },
        (
            "http.proxy_call",
            Deny,
            "forbidden",
            proxied(),
            json!({ "code": "service_disabled", "method": "POST", "path": "/v1/items" }),
        ),
    );
    for (request, meta) in [
        (request, json!({ "method": "POST", "path": "/v1/items" })),
        (&ProxiedRequest::tunnel(), json!({ "method": "CONNECT" })),
    ] {
        check(
            seen,
            AuditRecord::HttpProxyPassedThrough {
                agent: &w.agent.id,
                token: Some(&token_attr),
                vault: &w.vault,
                request,
            },
            (
                "http.proxy_passthrough",
                Allow,
                "allowed",
                Scope {
                    service: None,
                    ..proxied().token()
                },
                meta,
            ),
        );
    }
    let principals = ["deploy".to_owned()];
    for (outcome, decision, reason, meta) in [
        (
            Ok(7),
            Allow,
            "allowed",
            json!({ "principals": "[array: 1 item]", "ttl_seconds": 300, "serial": 7 }),
        ),
        (
            Err("validation_error"),
            Deny,
            "validation_error",
            json!({ "principals": "[array: 1 item]", "ttl_seconds": 300, "serial": null }),
        ),
    ] {
        check(
            seen,
            AuditRecord::SshCertSigned {
                target,
                credential,
                principals: &principals,
                ttl_seconds: 300,
                serial: outcome,
            },
            (
                "ssh.cert_signed",
                decision,
                reason,
                agent().credential().capability("ssh:sign"),
                meta,
            ),
        );
    }
}

/// `event_hash` of two linked events, computed outside this code base from the formula in
/// docs/architecture.md §2.3.
#[test]
fn typed_records_keep_the_documented_hash_chain() {
    let w = world();
    let mut locked = AuditRecord::VaultLocked {
        actor: &w.user.id,
        vault: &w.vault,
    }
    .at(NOW);
    locked.id = AuditEventId::from("event-1");
    let mut decided = AuditRecord::CapabilityDecided {
        kind: CapabilityKind::McpTool,
        target: target(&w),
        credential: None,
        outcome: CallOutcome::Denied("Vault locked"),
        record: &w.record,
    }
    .at(NOW + 1);
    decided.id = AuditEventId::from("event-2");

    let hex = |hash: &[u8]| hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let first = compute_audit_event_hash(1, &AUDIT_GENESIS_PREV_HASH, &locked);
    assert_eq!(hex(&first), FIRST_HASH);
    let second = compute_audit_event_hash(2, &first, &decided);
    assert_eq!(hex(&second), SECOND_HASH);
}

const FIRST_HASH: &str = "b86f997f42ef6162fd39a824a8bf37677e1f23cacafd2b34fde6ac2dcf0ad71d044330ea897c307c45438749bead8a8f06072718a03e47453f5f5a5aca4bc25e";
const SECOND_HASH: &str = "a328f0f8e7a0bf8983d01c16e8679ad0c598ce70869aec62ac63dd3f85397760aa437051e40971e9c3cef1ee8d4dad107aab94948f9a3ce89ad69a3365dbeb48";

#[test]
fn every_record_is_a_new_event() {
    let w = world();
    let locked = || AuditRecord::VaultLocked {
        actor: &w.user.id,
        vault: &w.vault,
    };
    assert_ne!(locked().at(NOW).id, locked().at(NOW).id);
}

/// The stored form of `record`, which must show no more in `Debug`.
#[track_caller]
fn stored(record: AuditRecord<'_>) -> NewAuditEvent {
    let shown = format!("{record:?}");
    let event = record.at(NOW);
    for text in [shown, format!("{event:?}")] {
        assert!(!text.contains(SECRET), "{text}");
    }
    event
}

fn meta(event: &NewAuditEvent) -> Value {
    serde_json::from_str(&event.sanitized_meta_json).unwrap()
}

#[test]
fn policy_rules_are_recorded_without_the_private_names_in_them() {
    let w = world();
    let capabilities = [
        format!("resource:https://docs.example.com/{SECRET}\\?q={SECRET}"),
        format!("resource:file:///home/{SECRET}/**"),
        format!("GET /v1/{SECRET}/*"),
        format!("prompt:about {SECRET}"),
        format!("ghp_{SECRET}"),
        "list_*".into(),
    ];
    let rules = capabilities.map(|capability| PolicyRule {
        capability,
        ..w.rule.clone()
    });
    let expected = json!([
        { "capability": "resource:https://docs.example.com/[redacted]", "effect": "allow" },
        { "capability": "resource:file:[redacted]", "effect": "allow" },
        { "capability": "GET /[redacted]", "effect": "allow" },
        { "capability": "prompt:[unusual name: 35 chars]", "effect": "allow" },
        { "capability": "[REDACTED]", "effect": "allow" },
        { "capability": "list_*", "effect": "allow" },
    ]);
    let created = stored(AuditRecord::GrantCreated {
        grant: &w.grant,
        vault: &w.vault.id,
        cross_user: false,
        rules: &rules,
    });
    assert_eq!(meta(&created)["rules"], expected);
    let replaced = stored(AuditRecord::GrantEdited {
        actor: &w.user.id,
        edit: GrantEdit::Rules,
        before: &w.grant,
        after: &w.grant,
        vault: &w.vault.id,
        new_rules: Some(&rules),
    });
    assert_eq!(meta(&replaced)["rules"], expected);
}

#[test]
fn catalog_changes_are_recorded_without_the_private_names_in_them() {
    let w = world();
    let changes = CatalogChanges {
        added: vec!["list_zones".into(), format!("ghp_{SECRET}")],
        removed: vec![format!("the {SECRET}")],
        changed: vec![format!("resource:https://docs.example.com/{SECRET}")],
        truncated: true,
    };
    assert!(!format!("{changes:?}").contains(SECRET));
    // The API still reports exact names.
    assert_eq!(json!(changes)["added"][1], format!("ghp_{SECRET}"));
    let synced = stored(AuditRecord::ServiceToolsSynced {
        actor: &w.user.id,
        service: &w.service,
        tool_count: 1,
        changes: &changes,
    });
    assert_eq!(
        meta(&synced)["changes"],
        json!({
            "added": ["list_zones", "[REDACTED]"],
            "removed": ["[unusual name: 33 chars]"],
            "changed": ["resource:https://docs.example.com/[redacted]"],
            "truncated": true,
        })
    );
}

#[test]
fn the_capability_of_an_older_approval_request_is_scrubbed_again() {
    let w = world();
    let approval = &ApprovalRequest {
        capability: format!("resource:https://docs.example.com/{SECRET}?q={SECRET}"),
        ..w.approval.clone()
    };
    let (by, vault) = (&w.user.id, &w.vault);
    let decided = |approved| AuditRecord::ApprovalDecided {
        by,
        vault,
        approval,
        approved,
        vault_unlocked: false,
        via: DecisionVia::Session,
    };
    for record in [
        decided(None),
        decided(Some((DecisionScope::Once, &w.lease))),
        AuditRecord::VaultUnlockedForApproval {
            by,
            vault,
            approval,
        },
        AuditRecord::VaultUnlockFailedForApproval {
            by,
            vault,
            approval,
        },
        AuditRecord::ApprovalRequested {
            target: target(&w),
            approval,
        },
    ] {
        assert_eq!(
            stored(record).capability.as_deref(),
            Some("resource:https://docs.example.com/[redacted]")
        );
    }
}

#[test]
fn a_call_record_keeps_only_the_scrubbed_call() {
    let w = world();
    let args = json!({ "body": SECRET, "token": SECRET, SECRET: 1, "limit": 5 });
    for (mode, arguments) in [
        (
            AuditRedactionMode::TruncatedScrubbed,
            json!({
                "body": "[string: 29 chars]", "token": "[REDACTED]", "limit": 5,
                "[other fields]": 1,
            }),
        ),
        (
            AuditRedactionMode::KeysOnly,
            json!({
                "body": "[REDACTED]", "token": "[REDACTED]", "limit": "[REDACTED]",
                "[other fields]": 1,
            }),
        ),
    ] {
        let capability = format!("resource:https://docs.example.com/{SECRET}");
        let record = CallRecord::undecided(&capability, &args, mode);
        assert!(!format!("{record:?}").contains(SECRET));
        let event = stored(AuditRecord::CapabilityDecided {
            kind: CapabilityKind::McpResource,
            target: target(&w),
            credential: None,
            outcome: CallOutcome::Allowed,
            record: &record,
        });
        assert_eq!(meta(&event)["arguments"], arguments);
        assert_eq!(
            event.capability.as_deref(),
            Some("resource:https://docs.example.com/[redacted]")
        );
    }
}

#[test]
fn a_delivery_failure_keeps_only_what_kind_of_error_it_was() {
    let w = world();
    let said = || format!("https://hooks.example.com/{SECRET}");
    for (error, detail) in [
        (MastError::Upstream(said()), "receiver could not be reached"),
        (
            MastError::Forbidden(said()),
            "receiver address is blocked by the egress policy",
        ),
        (
            MastError::EgressForbidden(said()),
            "receiver address is blocked by the egress policy",
        ),
        (MastError::Validation(said()), "channel config is invalid"),
        (MastError::Internal(said()), "alert could not be delivered"),
    ] {
        let event = stored(AuditRecord::ChannelDeliveryFailed {
            recipient: &w.user.id,
            channel: &w.channel.id,
            approval: &w.approval.id,
            failure: NotificationFailure::from_error(&error),
        });
        assert_eq!(meta(&event)["detail"], detail);
    }
}

#[test]
fn ssh_signing_requests_are_recorded_as_the_service_says() {
    let w = world();
    let principals = [SECRET.to_owned(), "deploy".to_owned()];
    for (mode, principals_shown, ttl_shown) in [
        (
            AuditRedactionMode::TruncatedScrubbed,
            "[array: 2 items]",
            json!(300),
        ),
        (
            AuditRedactionMode::KeysOnly,
            "[REDACTED]",
            json!("[REDACTED]"),
        ),
    ] {
        let service = Service {
            audit_redaction_mode: mode,
            ..w.service.clone()
        };
        for serial in [Ok(7), Err("forbidden")] {
            let record = AuditRecord::SshCertSigned {
                target: CallTarget {
                    service: &service,
                    ..target(&w)
                },
                credential: None,
                principals: &principals,
                ttl_seconds: 300,
                serial,
            };
            // Debug shows the same metadata.
            let shown = format!("{record:?}");
            assert_eq!(shown.contains("300"), mode != AuditRedactionMode::KeysOnly);
            assert!(!shown.contains("deploy"));
            assert_eq!(
                meta(&stored(record)),
                json!({
                    "principals": principals_shown, "ttl_seconds": ttl_shown, "serial": serial.ok(),
                })
            );
        }
    }
}

#[test]
fn labels_and_client_names_that_look_like_credentials_are_not_recorded() {
    let w = world();
    let user = &w.user.id;
    for (text, recorded) in [
        ("Desktop <App> 2.0", "Desktop <App> 2.0"),
        ("Alice\u{2019}s task-runner", "Alice\u{2019}s task-runner"),
        (&format!("mast_ag_{SECRET}"), "[REDACTED]"),
        (&format!("laptop ghp_{SECRET}"), "[REDACTED]"),
        (&format!("Bearer {SECRET}"), "[REDACTED]"),
        ("Basic dXNlcjpwYXNz", "[REDACTED]"),
        ("Basic laptop", "Basic laptop"),
        ("Basic notebook", "Basic notebook"),
        ("Work Laptop", "Work Laptop"),
        ("YubiKey 5C", "YubiKey 5C"),
        ("Claude Code", "Claude Code"),
        (
            &format!("https://user:{SECRET}@example.test/cb"),
            "[REDACTED]",
        ),
        (
            &format!("App https://example.test/cb?access_token={SECRET}"),
            "[REDACTED]",
        ),
    ] {
        let passkey = UserPasskey {
            label: text.into(),
            ..w.passkey.clone()
        };
        let client = InboundOAuthClient {
            client_name: text.into(),
            ..w.client.clone()
        };
        let code = InboundOAuthCode {
            client_name: text.into(),
            ..w.code.clone()
        };
        let label = Some(text);
        for (record, field) in [
            (
                AuditRecord::PasskeyRegistered { passkey: &passkey },
                "label",
            ),
            (
                AuditRecord::CliLoginApproved {
                    user,
                    session: &w.session,
                    label,
                    step_up_method: None,
                },
                "label",
            ),
            (AuditRecord::CliLoginDenied { user, label }, "label"),
            (
                AuditRecord::InboundClientRegistered { client: &client },
                "client_name",
            ),
            (
                AuditRecord::InboundClientAuthorized {
                    code: &code,
                    client_kind: InboundOAuthClientKind::Dcr,
                },
                "client_name",
            ),
        ] {
            assert!(format!("{record:?}").contains(recorded), "{record:?}");
            assert_eq!(meta(&stored(record))[field], recorded);
        }
    }
}

#[test]
fn a_client_id_is_recorded_whole_only_if_it_is_not_a_url() {
    let w = world();
    let url = format!("https://client.example.com:8443/{SECRET}/client.json?key={SECRET}");
    // Generated IDs are random, so may well contain what looks like the start of a token.
    let generated = "mast_oc_AAAAAAAAAAAAAAAAAAAAA-sk-AAAAAAA";
    for (client_id, recorded) in [
        (generated, generated),
        (&url, "https://client.example.com:8443/[redacted]"),
        (
            &format!("HTTP://user:{SECRET}@client.example.com?{SECRET}"),
            "HTTP://client.example.com/[redacted]",
        ),
        (&format!("https://{SECRET} x/#{SECRET}"), "https:[redacted]"),
    ] {
        let client = InboundOAuthClient {
            client_id: client_id.into(),
            ..w.client.clone()
        };
        let code = InboundOAuthCode {
            client_id: client_id.into(),
            ..w.code.clone()
        };
        for record in [
            AuditRecord::InboundClientRegistered { client: &client },
            AuditRecord::InboundClientAuthorized {
                code: &code,
                client_kind: InboundOAuthClientKind::Cimd,
            },
            AuditRecord::InboundTokenIssued {
                code: &code,
                token: &w.token,
            },
        ] {
            assert!(format!("{record:?}").contains(recorded), "{record:?}");
            assert_eq!(meta(&stored(record))["client_id"], recorded);
        }
    }
}

#[test]
fn a_channel_target_is_recorded_without_what_its_url_gives_access_to() {
    let w = world();
    let url = format!("https://user:{SECRET}@hooks.example:8443/{SECRET}?key={SECRET}#{SECRET}");
    for (target, recorded) in [
        (
            ChannelTargetPreview::ntfy(&url, &format!("abc{SECRET}")),
            "ntfy https://hooks.example:8443/abc…",
        ),
        (
            ChannelTargetPreview::ntfy(&url, "short"),
            "ntfy https://hooks.example:8443/…",
        ),
        (
            ChannelTargetPreview::matrix(&url),
            "matrix https://hooks.example:8443/…",
        ),
        (
            ChannelTargetPreview::slack(&url),
            "slack https://hooks.example:8443/…",
        ),
        (
            ChannelTargetPreview::webhook(&url, true),
            "webhook https://hooks.example:8443/… (signed)",
        ),
        (
            ChannelTargetPreview::webhook(SECRET, false),
            "webhook [invalid url]/…",
        ),
    ] {
        assert!(!format!("{target:?}").contains(SECRET));
        let record = AuditRecord::ChannelCreated {
            channel: &w.channel,
            target: &target,
            allow_quick_actions: false,
            allowed_cidrs: &[],
            allow_loopback: false,
        };
        assert!(format!("{record:?}").contains(recorded), "{record:?}");
        assert_eq!(meta(&stored(record))["target"], recorded);
    }
}

#[test]
fn an_oidc_provider_is_recorded_without_a_credential_in_its_id() {
    let w = world();
    for (id, recorded) in [
        ("corp-sso", "corp-sso"),
        ("Corp SSO", "Corp SSO"),
        (&format!("https://{SECRET}@idp.example"), "[REDACTED]"),
        (&format!("ghp_{SECRET}"), "[REDACTED]"),
    ] {
        let provider = &OidcProviderId::from_config(id);
        assert!(!format!("{provider:?}").contains(SECRET));
        for record in [
            AuditRecord::OidcLoggedIn {
                user: &w.user.id,
                provider,
            },
            AuditRecord::OidcLoginDenied {
                provider,
                reason: "OIDC code exchange failed",
            },
        ] {
            assert!(format!("{record:?}").contains(recorded), "{record:?}");
            let expected = json!({ "method": "oidc", "provider": recorded });
            assert_eq!(meta(&stored(record)), expected);
        }
    }
}

#[test]
fn every_step_up_method_of_a_session_is_recorded_by_its_stored_name() {
    let w = world();
    for method in ["password", "totp", "recovery_code", "passkey", "oidc"] {
        let step_up_method = StepUpMethod::parse(method);
        assert_eq!(step_up_method.map(StepUpMethod::as_str), Some(method));
        let record = AuditRecord::CliLoginApproved {
            user: &w.user.id,
            session: &w.session,
            label: None,
            step_up_method,
        };
        assert!(format!("{record:?}").contains(method));
        assert_eq!(meta(&stored(record))["step_up_method"], method);
    }
    assert_eq!(StepUpMethod::parse(SECRET), None);
}

#[test]
fn a_call_cannot_claim_how_many_fields_were_left_out() {
    let w = world();
    let args = json!({ "[other fields]": 42 });
    for mode in [
        AuditRedactionMode::TruncatedScrubbed,
        AuditRedactionMode::KeysOnly,
    ] {
        let event = stored(AuditRecord::CapabilityDecided {
            kind: CapabilityKind::McpTool,
            target: target(&w),
            credential: None,
            outcome: CallOutcome::Allowed,
            record: &CallRecord::undecided("list_zones", &args, mode),
        });
        assert_eq!(meta(&event)["arguments"], json!({ "[other fields]": 1 }));
    }
}

#[test]
fn names_that_are_urls_are_recorded_by_their_origin_only() {
    let w = world();
    let url = format!("https://hooks.example.test/{SECRET}");
    let safe = "https://hooks.example.test/[redacted]";

    let changes = CatalogChanges {
        added: vec![url.clone(), "dns/list".into(), "mcp:ping".into()],
        ..CatalogChanges::default()
    };
    // The API still reports exact names.
    assert_eq!(json!(changes)["added"][0], url);
    let synced = stored(AuditRecord::ServiceToolsSynced {
        actor: &w.user.id,
        service: &w.service,
        tool_count: 3,
        changes: &changes,
    });
    let added = json!([safe, "dns/list", "mcp:ping"]);
    assert_eq!(meta(&synced)["changes"]["added"], added);

    let rules = [url.as_str(), "mcp:ping"].map(|capability| PolicyRule {
        capability: capability.into(),
        ..w.rule.clone()
    });
    let created = stored(AuditRecord::GrantCreated {
        grant: &w.grant,
        vault: &w.vault.id,
        cross_user: false,
        rules: &rules,
    });
    assert_eq!(
        meta(&created)["rules"],
        json!([
            { "capability": safe, "effect": "allow" },
            { "capability": "mcp:ping", "effect": "allow" },
        ])
    );

    let mode = AuditRedactionMode::TruncatedScrubbed;
    for (name, recorded) in [
        (url.clone(), safe.to_owned()),
        (format!("prompt:{url}"), format!("prompt:{safe}")),
        ("dns/list".into(), "dns/list".into()),
    ] {
        let called = stored(AuditRecord::CapabilityDecided {
            kind: CapabilityKind::McpTool,
            target: target(&w),
            credential: None,
            outcome: CallOutcome::Allowed,
            record: &CallRecord::undecided(&name, &json!({}), mode),
        });
        assert_eq!(called.capability.as_ref(), Some(&recorded));
        // Both what older versions stored, and what is stored now.
        for capability in [name, recorded.clone()] {
            let decided = stored(AuditRecord::ApprovalDecided {
                by: &w.user.id,
                vault: &w.vault,
                approval: &ApprovalRequest {
                    capability,
                    ..w.approval.clone()
                },
                approved: None,
                vault_unlocked: false,
                via: DecisionVia::Session,
            });
            assert_eq!(decided.capability.as_ref(), Some(&recorded));
        }
    }
}

#[test]
fn a_channel_host_that_looks_like_a_credential_is_not_recorded() {
    let w = world();
    for (host, recorded) in [
        ("ntfy.example.test", "webhook https://ntfy.example.test/…"),
        (
            "ghp_s3ntinelexample.example.test:8443",
            "webhook https://[redacted]/…",
        ),
        // URLs are parsed into lowercase, which would hide this one.
        (
            "u:p@AKIAS3NTINELEXAMPLE1.example.test",
            "webhook https://[redacted]/…",
        ),
    ] {
        let target = ChannelTargetPreview::webhook(&format!("https://{host}/x"), false);
        assert_eq!(target.as_str(), recorded);
        let record = AuditRecord::ChannelCreated {
            channel: &w.channel,
            target: &target,
            allow_quick_actions: false,
            allowed_cidrs: &[],
            allow_loopback: false,
        };
        for shown in [format!("{target:?}"), format!("{record:?}")] {
            assert!(shown.contains(recorded), "{shown}");
            assert!(!shown.to_lowercase().contains("s3ntinel"), "{shown}");
        }
        assert_eq!(meta(&stored(record))["target"], recorded);
    }
}

/// The `meta` of an allowed HTTP proxy call.
fn proxied_meta(request: &ProxiedRequest) -> Value {
    let w = world();
    let event = AuditRecord::HttpProxyPassedThrough {
        agent: &w.agent.id,
        token: None,
        vault: &w.vault,
        request,
    }
    .at(NOW);
    serde_json::from_str(&event.sanitized_meta_json).unwrap()
}

fn stored_path(target: &str) -> String {
    let meta = proxied_meta(&ProxiedRequest::new("GET", target));
    meta["path"].as_str().unwrap().to_owned()
}

#[test]
fn a_proxied_request_keeps_ordinary_paths_and_methods() {
    for path in [
        "/",
        "/v1/conversations/42/messages",
        "/repos/example/mast/pulls/7",
        "/documents/123:batchUpdate",
        "/files/annual%20report.pdf",
        "/v1/items/%2E%2E/admin",
        "/items/01890a5d-ac96-774b-bcce-b302099a8057",
        "//v1//items",
        "/@scope/package",
    ] {
        assert_eq!(stored_path(path), path);
    }
    for (method, stored) in [
        ("GET", "GET"),
        ("DELETE", "DELETE"),
        ("TRACE", "TRACE"),
        ("get", "[other]"),
        ("mast_ag_private", "[other]"),
    ] {
        let meta = proxied_meta(&ProxiedRequest::new(method, "/"));
        assert_eq!(meta, json!({ "method": stored, "path": "/" }));
    }
}

#[test]
fn a_proxied_request_drops_everything_around_the_path() {
    for target in [
        "/v1/items?api_key=hunter2&foo=bar",
        "/v1/items#hunter2",
        "/v1/items?next=/a#hunter2",
        "https://hunter2:hunter2@api.example.com/v1/items?api_key=hunter2",
        "http://hunter2@api.example.com/v1/items#hunter2",
    ] {
        assert_eq!(stored_path(target), "/v1/items");
    }
    assert_eq!(stored_path("https://hunter2@api.example.com"), "/");
    assert_eq!(stored_path("https://hunter2@api.example.com?hunter2"), "/");
}

#[test]
fn a_proxied_request_redacts_segments_that_may_hold_credentials() {
    for (target, stored) in [
        // Delimiters that were encoded, once or twice, and what follows them.
        ("/v1/items%3Fapi_key=hunter2/hunter2", "/v1/[REDACTED]"),
        ("/v1/items%23hunter2/hunter2", "/v1/[REDACTED]"),
        ("/v1/items%253Fapi_key=hunter2/hunter2", "/v1/[REDACTED]"),
        ("/v1/items%zzhunter2/hunter2", "/v1/[REDACTED]"),
        ("/v1/%FFhunter2/hunter2", "/v1/[REDACTED]"),
        ("/v1/items;sid=hunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/items%3Bsid=hunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/a%2Fhunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/a%0Ahunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/token=hunter2/next", "/v1/[REDACTED]/next"),
        ("//user:hunter2@example.com/next", "//[REDACTED]/next"),
        // User information without a password, also once the slashes are normalized.
        ("//alice@example.test/items", "//[REDACTED]/items"),
        ("/alice@example.test/items", "/[REDACTED]/items"),
        ("//alice%40example.test/items", "//[REDACTED]/items"),
        ("//@alice@example.test:443/items", "//[REDACTED]/items"),
        (
            "/fetch/https://alice@example.test/x",
            "/fetch/[REDACTED]//[REDACTED]/x",
        ),
        (
            "/fetch/user%3Ahunter2%40example.com/x",
            "/fetch/[REDACTED]/x",
        ),
        ("/v1/mast_ag_hunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/mast%5Fag%5Fhunter2/next", "/v1/[REDACTED]/next"),
        ("/v1/ghp_hunter2/next", "/v1/[REDACTED]/next"),
        // Without a known prefix.
        (
            "/bot123456789:AAHdqTcvCH1vGWJxf_Seof-SAs0/sendMessage",
            "/[REDACTED]/sendMessage",
        ),
        (
            "/services/T0001/B0001/abcdEFGH1234ijklMNOP5678",
            "/services/T0001/B0001/[REDACTED]",
        ),
        (
            "/hooks/0123456789abcdef0123456789abcdef/run",
            "/hooks/[REDACTED]/run",
        ),
    ] {
        assert_eq!(stored_path(target), stored);
    }
}

#[test]
fn a_proxied_request_redacts_the_authority_of_a_network_path() {
    for (raw, canonical, stored) in [
        (
            "//example.test:8443/items",
            "/example.test:8443/items",
            "/[REDACTED]/items",
        ),
        (
            "//example.test/items",
            "/example.test/items",
            "/[REDACTED]/items",
        ),
        (
            "//example%2Etest%3A8443/items",
            "/example.test%3A8443/items",
            "/[REDACTED]/items",
        ),
        ("///example.test:8443", "/example.test:8443", "/[REDACTED]"),
        (
            "//./example.test:8443/items",
            "/example.test:8443/items",
            "/[REDACTED]/items",
        ),
        (
            "//[::1]:8443/items",
            "/[::1]:8443/items",
            "/[REDACTED]/items",
        ),
        // Ordinary paths.
        ("//v1//items", "/v1/items", "/v1/items"),
        ("//v1/report.pdf", "/v1/report.pdf", "/v1/report.pdf"),
        ("/v1/items", "/v1/items", "/v1/items"),
        ("/report.pdf", "/report.pdf", "/report.pdf"),
        ("/documents:batch", "/documents:batch", "/documents:batch"),
        ("//", "/", "/"),
    ] {
        let mut request = ProxiedRequest::new("GET", canonical);
        request.redact_authority(raw);
        assert_eq!(proxied_meta(&request)["path"], stored);
        // The same without normalizing it first.
        if stored.contains("[REDACTED]") {
            let meta = proxied_meta(&ProxiedRequest::new("GET", raw)).to_string();
            assert!(!meta.contains("example") && !meta.contains("8443"));
        } else {
            assert_eq!(stored_path(raw), raw);
        }
    }
    assert_eq!(
        stored_path("//example.test:8443/items"),
        "//[REDACTED]/items"
    );
    assert_eq!(
        stored_path("//../example.test:8443/items"),
        "//../[REDACTED]/items"
    );
    let mut tunnel = ProxiedRequest::tunnel();
    tunnel.redact_authority("//example.test:8443/items");
    assert_eq!(proxied_meta(&tunnel), json!({ "method": "CONNECT" }));
}

#[test]
fn a_proxied_request_redacts_known_values_in_any_form() {
    for (path, value, stored) in [
        ("/botPLACEHOLDER/send", "PLACEHOLDER", "/[REDACTED]/send"),
        ("/bot%50LACEHOLDER/send", "PLACEHOLDER", "/[REDACTED]/send"),
        ("/bot%7B%7Bkey%7D%7D/send", "{{key}}", "/[REDACTED]/send"),
        ("/v1/a%20b/send", "a b", "/v1/[REDACTED]/send"),
        // Over several segments, also if the canonical path lost a slash.
        ("/v1/ab/cd/send", "ab/cd", "/[REDACTED]"),
        ("/v1/ab/cd/send", "ab//cd", "/[REDACTED]"),
        // Half of it looks like a token, so was redacted before.
        (
            "/v1/abcdEFGH1234ijklMNOP/tail/send",
            "abcdEFGH1234ijklMNOP/tail",
            "/[REDACTED]",
        ),
        ("/v1/items", "", "/v1/items"),
        ("/v1/items", "elsewhere", "/v1/items"),
        ("/v1/items", "else/where", "/v1/items"),
    ] {
        let mut request = ProxiedRequest::new("GET", path);
        request.redact(value);
        assert_eq!(proxied_meta(&request)["path"], stored);
    }
    let mut tunnel = ProxiedRequest::tunnel();
    tunnel.redact("CONNECT");
    assert_eq!(proxied_meta(&tunnel), json!({ "method": "CONNECT" }));
}

#[test]
fn a_proxied_request_bounds_long_paths_after_redacting_them() {
    let whole = format!("/{}", "a".repeat(511));
    assert_eq!(stored_path(&whole), whole);
    assert_eq!(
        stored_path(&format!("{whole}bc")),
        format!("{whole}...[truncated]")
    );
    // Cutting first would leave the start of the value.
    let mut request = ProxiedRequest::new("GET", &format!("/{}/hunter2", "a".repeat(505)));
    request.redact("hunter2");
    let meta = proxied_meta(&request);
    assert!(!meta["path"].as_str().unwrap().contains("hunt"));
    // Cuts between characters, and redacting does not make it longer either.
    for path in ["/é".repeat(20_000), "/;".repeat(20_000)] {
        assert!(stored_path(&path).chars().count() < 600);
    }
}

#[test]
fn token_label_and_prefix_sanitization_strips_controls_bidi_and_secrets() {
    assert_eq!(sanitize_token_label("codex"), Some("codex".into()));
    for blank in ["", "   ", "\r\n\t", "\u{202e}\u{200b}\u{feff}"] {
        assert_eq!(sanitize_token_label(blank), None);
    }
    assert_eq!(
        sanitize_token_label("  codex\r\nTitle: spoof\u{202e}nimda\tcli  "),
        Some("codex Title: spoofnimda cli".into())
    );
    assert_eq!(
        sanitize_token_label(&"a".repeat(80)).as_deref(),
        Some("a".repeat(64).as_str())
    );
    // Secret material past the 64-character cap is scrubbed before truncation.
    let trailing_secret = format!("{} https://user:hunter2@api.example.test", "a".repeat(62));
    let cleaned = sanitize_token_label(&trailing_secret).unwrap();
    assert!(cleaned.chars().count() <= 64);
    assert!(!cleaned.contains("hunter2") && !cleaned.contains("user:"));

    assert_eq!(
        sanitize_token_prefix("aaaaaaaaaaaa").as_deref(),
        Some("aaaaaaaaaaaa")
    );
    assert_eq!(
        sanitize_token_prefix("mast_ag_aaaaaaaaaaaa_secret").as_deref(),
        Some("mast_ag_aaaaaaaaaaaa")
    );
    assert_eq!(
        sanitize_token_prefix("AbCd\r\n\u{202e}01234567899999999999999").as_deref(),
        Some("AbCd0123456789999999")
    );
}
