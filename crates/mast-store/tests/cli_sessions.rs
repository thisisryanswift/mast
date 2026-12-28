//! CLI sessions are created only on the authority of a live, still sufficient browser session.

mod common;

use common::*;
use mast_core::*;
use mast_store::*;

const WINDOW: i64 = 60_000;
const NOW: i64 = T0 + 10_000;

struct Setup {
    store: SqliteStore,
    user: User,
    parent: UserSession,
}

fn session(user: &User, hash: u8, method: &str) -> UserSession {
    UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash: vec![hash; 64],
        step_up_at: Some(T0),
        step_up_method: Some(method.into()),
        expires_at: T0 + 1_000_000,
        created_at: T0,
    }
}

async fn setup(store: SqliteStore, method: &str) -> Setup {
    let user = user("alice");
    store.create_user(&user).await.unwrap();
    let parent = session(&user, 1, method);
    store.create_session(&parent).await.unwrap();
    Setup {
        store,
        user,
        parent,
    }
}

impl Setup {
    /// An approval based on `parent` as it was read before anything else happened.
    fn approval(&self) -> CliSessionApproval {
        let method = self.parent.step_up_method.as_deref().unwrap();
        CliSessionApproval {
            session: session(&self.user, 2, method),
            parent: self.parent.id.clone(),
            step_up_window_ms: WINDOW,
            audit_event: NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: NOW,
                event_type: "cli_login_approved".into(),
                actor_kind: ActorKind::User,
                actor_id: Some(self.user.id.to_string()),
                owner_user_id: Some(self.user.id.clone()),
                vault_id: None,
                service_id: None,
                credential_id: None,
                capability: None,
                decision: AuditDecision::Allow,
                reason: "test".into(),
                sanitized_meta_json: "{}".into(),
            },
            now_ms: NOW,
        }
    }

    async fn child_exists(&self) -> bool {
        let child = self.store.get_session_by_hash(&[2; 64], NOW).await;
        child.unwrap().is_some()
    }

    async fn audit_count(&self) -> usize {
        self.store
            .list_all_audit_events_ordered()
            .await
            .unwrap()
            .len()
    }

    async fn assert_refused(&self, approval: CliSessionApproval, expected: CliSessionOutcome) {
        let outcome = self.store.create_cli_session(approval).await.unwrap();
        assert_eq!(outcome, expected);
        assert!(!self.child_exists().await);
        assert_eq!(self.audit_count().await, 0);
    }

    async fn enroll_totp(&self, session: &SessionId) {
        let pending = UserTotp {
            user_id: self.user.id.clone(),
            suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
            secret_enc: b"seed".to_vec(),
            enabled: false,
            last_used_step: None,
            setup_session_id: Some(session.clone()),
            failed_attempts: 0,
            locked_until: None,
            created_at: T0,
            enabled_at: None,
        };
        self.store.upsert_pending_totp(&pending).await.unwrap();
        let confirmed = self
            .store
            .enable_user_totp_and_replace_recovery_codes(
                &self.user.id,
                b"seed",
                1,
                &[],
                session,
                T0,
                NOW,
            )
            .await;
        assert!(confirmed.unwrap());
    }
}

#[tokio::test]
async fn a_live_session_creates_a_child_and_its_audit_event_together() {
    let s = setup(store().await, "password").await;
    let outcome = s.store.create_cli_session(s.approval()).await.unwrap();
    assert_eq!(outcome, CliSessionOutcome::Created);
    assert!(s.child_exists().await);
    assert_eq!(s.audit_count().await, 1);
}

#[tokio::test]
async fn a_session_that_ended_authorizes_nothing() {
    let s = setup(store().await, "password").await;
    let mut expired = s.approval();
    expired.now_ms = s.parent.expires_at;
    s.assert_refused(expired, CliSessionOutcome::ParentGone)
        .await;
    s.store
        .delete_session_by_hash(&s.parent.token_hash)
        .await
        .unwrap();
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
}

#[tokio::test]
async fn a_step_up_that_is_old_or_was_replaced_authorizes_nothing() {
    let s = setup(store().await, "password").await;
    let mut stale = s.approval();
    stale.now_ms = T0 + WINDOW + 1;
    s.assert_refused(stale, CliSessionOutcome::StepUpChanged)
        .await;
    s.store
        .update_session_step_up(&s.parent.id, NOW, "password")
        .await
        .unwrap();
    s.assert_refused(s.approval(), CliSessionOutcome::StepUpChanged)
        .await;
}

#[tokio::test]
async fn enrolling_totp_meanwhile_voids_a_password_step_up() {
    // In the approving session itself, which survives and becomes a `totp` one.
    let s = setup(store().await, "password").await;
    s.enroll_totp(&s.parent.id).await;
    s.assert_refused(s.approval(), CliSessionOutcome::StepUpChanged)
        .await;

    // In another session, which revokes the approving one.
    let s = setup(store().await, "password").await;
    let other = session(&s.user, 3, "password");
    s.store.create_session(&other).await.unwrap();
    s.enroll_totp(&other.id).await;
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
}

#[tokio::test]
async fn a_factor_that_was_removed_no_longer_authorizes() {
    for method in ["totp", "recovery_code", "passkey", "unknown"] {
        let s = setup(store().await, method).await;
        s.assert_refused(s.approval(), CliSessionOutcome::StepUpChanged)
            .await;
    }
}

#[tokio::test]
async fn a_disabled_user_gets_no_session_and_cannot_collect_one() {
    let db = TempDb::new();
    let s = setup(SqliteStore::connect(&db.url()).await.unwrap(), "password").await;
    let child = session(&s.user, 4, "password");
    s.store.create_session(&child).await.unwrap();
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    sqlx::query("UPDATE users SET disabled_at = 1")
        .execute(&raw)
        .await
        .unwrap();
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
    let activated = s.store.activate_cli_session(&[4; 64], T0 + 9, NOW).await;
    assert!(!activated.unwrap());
}

#[tokio::test]
async fn a_failed_audit_append_creates_no_session() {
    let db = TempDb::new();
    let s = setup(SqliteStore::connect(&db.url()).await.unwrap(), "password").await;
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .execute(&raw)
    .await
    .unwrap();
    assert!(s.store.create_cli_session(s.approval()).await.is_err());
    assert!(!s.child_exists().await);
}

#[tokio::test]
async fn activation_sets_the_lifetime_once_or_twice_but_never_revives() {
    let s = setup(store().await, "password").await;
    let end = NOW + 5_000;
    for _ in 0..2 {
        let activated = s.store.activate_cli_session(&[1; 64], end, NOW).await;
        assert!(activated.unwrap());
    }
    let session = s.store.get_session_by_hash(&[1; 64], NOW).await.unwrap();
    assert_eq!(session.unwrap().expires_at, end);
    for (hash, now) in [(1, end), (9, NOW)] {
        let activated = s
            .store
            .activate_cli_session(&[hash; 64], end + 1, now)
            .await;
        assert!(!activated.unwrap());
    }
}
