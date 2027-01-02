//! CLI sessions are created only on the authority of a live, still sufficient browser session.

mod common;

use std::time::{Duration, Instant};

use common::*;
use mast_core::*;
use mast_store::*;

const WINDOW: i64 = 60_000;
const HOUR: i64 = 3_600_000;

struct Setup {
    store: SqliteStore,
    user: User,
    parent: UserSession,
}

fn session(user: &User, hash: u8, method: &str) -> UserSession {
    let now = now_ms();
    UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash: vec![hash; 64],
        step_up_at: Some(now),
        step_up_method: Some(method.into()),
        expires_at: now + HOUR,
        created_at: now,
    }
}

async fn setup_with(store: SqliteStore, method: &str, edit: fn(&mut UserSession)) -> Setup {
    let user = user("alice");
    store.create_user(&user).await.unwrap();
    let mut parent = session(&user, 1, method);
    edit(&mut parent);
    store.create_session(&parent).await.unwrap();
    Setup {
        store,
        user,
        parent,
    }
}

async fn setup(store: SqliteStore, method: &str) -> Setup {
    setup_with(store, method, |_| {}).await
}

/// A database that another connection can lock or tamper with.
async fn shared(db: &TempDb) -> (SqliteStore, sqlx::SqlitePool) {
    let store = SqliteStore::connect(&db.url()).await.unwrap();
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    (store, raw)
}

async fn execute(raw: &sqlx::SqlitePool, sql: &'static str) {
    sqlx::query(sql).execute(raw).await.unwrap();
}

/// Runs `sql` in a write transaction that stays open for `delay` while `blocked` waits for it.
async fn behind_a_writer<T>(
    raw: &sqlx::SqlitePool,
    sql: &'static str,
    delay: Duration,
    blocked: impl Future<Output = T>,
) -> T {
    let mut writer = raw.begin_with("BEGIN IMMEDIATE").await.unwrap();
    sqlx::query(sql).execute(&mut *writer).await.unwrap();
    let started = Instant::now();
    let release = async {
        tokio::time::sleep(delay).await;
        writer.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(blocked, release);
    assert!(started.elapsed() >= delay);
    result
}

impl Setup {
    /// An approval based on `parent` as it was read before anything else happened.
    fn approval(&self) -> CliSessionApproval {
        CliSessionApproval {
            session: SessionId::new(),
            user: self.user.id.clone(),
            token_hash: vec![2; 64],
            parent: self.parent.id.clone(),
            step_up_at: self.parent.step_up_at,
            step_up_method: self.parent.step_up_method.clone(),
            step_up_window_ms: WINDOW,
            deadline: now_ms() + WINDOW,
            audit_event: NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: 0,
                event_type: "cli_login_approved".into(),
                actor_kind: ActorKind::User,
                actor_id: Some(self.user.id.to_string()),
                agent_token_id: None,
                agent_token_prefix: None,
                agent_token_label: None,
                owner_user_id: Some(self.user.id.clone()),
                vault_id: None,
                service_id: None,
                credential_id: None,
                capability: None,
                decision: AuditDecision::Allow,
                reason: "test".into(),
                sanitized_meta_json: "{}".into(),
            },
        }
    }

    async fn child(&self) -> Option<UserSession> {
        let child = self.store.get_session_by_hash(&[2; 64], now_ms()).await;
        child.unwrap()
    }

    async fn collect(&self) -> MastResult<Option<(UserSession, User)>> {
        let deadline = now_ms() + WINDOW;
        self.store
            .collect_cli_session(&[2; 64], HOUR, deadline)
            .await
    }

    async fn audit_count(&self) -> usize {
        self.store
            .list_all_audit_events_ordered()
            .await
            .unwrap()
            .len()
    }

    async fn assert_refused(&self, approval: CliSessionApproval, expected: CliSessionOutcome) {
        let audited = self.audit_count().await;
        let outcome = self.store.create_cli_session(approval).await.unwrap();
        assert_eq!(outcome, expected);
        assert!(self.child().await.is_none());
        assert_eq!(self.audit_count().await, audited);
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
            created_at: now_ms(),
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
                0,
                now_ms(),
            )
            .await;
        assert!(confirmed.unwrap());
    }
}

#[tokio::test]
async fn a_live_session_creates_a_child_and_its_audit_event_together() {
    let s = setup(store().await, "password").await;
    let approval = s.approval();
    let deadline = approval.deadline;
    let outcome = s.store.create_cli_session(approval).await.unwrap();
    assert_eq!(outcome, CliSessionOutcome::Created);
    let child = s.child().await.unwrap();
    assert_eq!(child.step_up_at, s.parent.step_up_at);
    assert_eq!(child.step_up_method, s.parent.step_up_method);
    // It lasts only as long as the login until it is collected.
    assert_eq!(child.expires_at, deadline);
    let events = s.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].occurred_at, child.created_at);
}

#[tokio::test]
async fn a_session_that_ended_authorizes_nothing() {
    let expired = |parent: &mut UserSession| parent.expires_at = now_ms();
    let s = setup_with(store().await, "password", expired).await;
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
    let s = setup(store().await, "password").await;
    s.store
        .delete_session_by_hash(&s.parent.token_hash)
        .await
        .unwrap();
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
}

#[tokio::test]
async fn a_step_up_that_is_old_in_the_future_or_was_replaced_authorizes_nothing() {
    let old: fn(&mut UserSession) = |p| p.step_up_at = Some(now_ms() - WINDOW - 1);
    let future: fn(&mut UserSession) = |p| p.step_up_at = Some(now_ms() + 10_000);
    for edit in [old, future, |p| p.step_up_at = None] {
        let s = setup_with(store().await, "password", edit).await;
        s.assert_refused(s.approval(), CliSessionOutcome::StepUpChanged)
            .await;
    }
    let s = setup(store().await, "password").await;
    let replaced = s.parent.step_up_at.unwrap() - 1;
    s.store
        .update_session_step_up(&s.parent.id, replaced, "password")
        .await
        .unwrap();
    s.assert_refused(s.approval(), CliSessionOutcome::StepUpChanged)
        .await;
}

#[tokio::test]
async fn time_spent_waiting_for_another_writer_counts() {
    const LEFT: i64 = 300;
    let delay = Duration::from_millis(600);
    let parent_ends: fn(&mut UserSession) = |p| p.expires_at = now_ms() + LEFT;
    let step_up_ends: fn(&mut UserSession) = |p| p.step_up_at = Some(now_ms() - WINDOW + LEFT);
    let unchanged: fn(&mut UserSession) = |_| {};
    for (edit, login_left, expected) in [
        (parent_ends, WINDOW, CliSessionOutcome::ParentGone),
        (step_up_ends, WINDOW, CliSessionOutcome::StepUpChanged),
        (unchanged, LEFT, CliSessionOutcome::TooLate),
        (unchanged, WINDOW, CliSessionOutcome::Created),
    ] {
        let db = TempDb::new();
        let (store, raw) = shared(&db).await;
        let s = setup_with(store, "password", edit).await;
        let mut approval = s.approval();
        approval.deadline = now_ms() + login_left;
        let create = s.store.create_cli_session(approval);
        let outcome = behind_a_writer(&raw, "UPDATE users SET email = NULL", delay, create).await;
        assert_eq!(outcome.unwrap(), expected);
        let created = expected == CliSessionOutcome::Created;
        assert_eq!(s.child().await.is_some(), created);
        assert_eq!(s.audit_count().await, usize::from(created));
    }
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
async fn a_disabled_user_gets_no_session() {
    let db = TempDb::new();
    let (store, raw) = shared(&db).await;
    let s = setup(store, "password").await;
    execute(&raw, "UPDATE users SET disabled_at = 1").await;
    s.assert_refused(s.approval(), CliSessionOutcome::ParentGone)
        .await;
}

#[tokio::test]
async fn a_failed_audit_append_creates_no_session() {
    let db = TempDb::new();
    let (store, raw) = shared(&db).await;
    let s = setup(store, "password").await;
    execute(
        &raw,
        "CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .await;
    assert!(s.store.create_cli_session(s.approval()).await.is_err());
    assert!(s.child().await.is_none());
}

#[tokio::test]
async fn collecting_returns_the_user_and_counts_the_lifetime_from_the_approval() {
    let s = setup(store().await, "password").await;
    assert!(s.collect().await.unwrap().is_none());
    s.store.create_cli_session(s.approval()).await.unwrap();
    let staged = s.child().await.unwrap();
    for _ in 0..2 {
        let (session, user) = s.collect().await.unwrap().unwrap();
        assert_eq!(session.expires_at, staged.created_at + HOUR);
        assert_eq!(session.id, staged.id);
        assert_eq!(user.id, s.user.id);
        assert_eq!(s.child().await.unwrap().expires_at, session.expires_at);
    }
}

#[tokio::test]
async fn nothing_is_collected_after_the_deadline_even_if_it_passes_while_waiting() {
    let db = TempDb::new();
    let (store, raw) = shared(&db).await;
    let s = setup(store, "password").await;
    let mut approval = s.approval();
    approval.deadline = now_ms() + 400;
    let deadline = approval.deadline;
    s.store.create_cli_session(approval).await.unwrap();
    let collect = s.store.collect_cli_session(&[2; 64], HOUR, deadline);
    let delay = Duration::from_millis(700);
    let collected = behind_a_writer(&raw, "UPDATE users SET email = NULL", delay, collect).await;
    assert!(collected.unwrap().is_none());
    // The row itself ended too, and nothing revives it.
    assert!(s.child().await.is_none());
    assert!(s.collect().await.unwrap().is_none());
}

#[tokio::test]
async fn a_user_disabled_during_pickup_gets_nothing() {
    let db = TempDb::new();
    let (store, raw) = shared(&db).await;
    let s = setup(store, "password").await;
    s.store.create_cli_session(s.approval()).await.unwrap();
    let staged = s.child().await.unwrap();
    let delay = Duration::from_millis(200);
    let disable = "UPDATE users SET disabled_at = 1";
    let collected = behind_a_writer(&raw, disable, delay, s.collect()).await;
    assert!(collected.unwrap().is_none());
    assert_eq!(s.child().await.unwrap().expires_at, staged.expires_at);
}

#[tokio::test]
async fn a_fault_after_the_update_leaves_the_session_as_short_lived_as_before() {
    let db = TempDb::new();
    let (store, raw) = shared(&db).await;
    let s = setup(store, "password").await;
    s.store.create_cli_session(s.approval()).await.unwrap();
    let staged = s.child().await.unwrap();
    execute(
        &raw,
        "CREATE TRIGGER fail AFTER UPDATE ON user_sessions BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .await;
    assert!(s.collect().await.is_err());
    assert_eq!(s.child().await.unwrap().expires_at, staged.expires_at);
    execute(&raw, "DROP TRIGGER fail").await;
    assert!(s.collect().await.unwrap().is_some());
}
