//! A login creates a session only if what the User proved still holds in the transaction that
//! creates it, whichever proof it was and whatever changed since it was verified.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use mast_core::*;
use mast_store::*;

/// Of the account as each proof was verified; `Change` replaces them.
const PASSWORD_HASH: &str = "$argon2id$v=19$placeholder";
const PASSKEY: &str = "counter 1";
const PASSKEY_USED: &str = "counter 2";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Proved {
    Password,
    Totp,
    RecoveryCode,
    Passkey,
    PasswordAndPasskey,
}
use Proved::*;

const ALL: [Proved; 5] = [Password, Totp, RecoveryCode, Passkey, PasswordAndPasskey];

impl Proved {
    fn step_up_method(self) -> &'static str {
        match self {
            Password => "password",
            Totp => "totp",
            RecoveryCode => "recovery_code",
            Passkey | PasswordAndPasskey => "passkey",
        }
    }

    fn uses_passkey(self) -> bool {
        matches!(self, Passkey | PasswordAndPasskey)
    }
}

/// One account per case, set up so that `proved` is enough to log in.
struct Login {
    user: User,
    session: UserSession,
    passkey: PasskeyUse,
    proved: Proved,
}

impl Login {
    async fn new(s: &SqliteStore, raw: &sqlx::SqlitePool, n: u8, proved: Proved) -> Self {
        let user = user(&format!("user-{n}"));
        assert_eq!(user.password_hash.as_deref(), Some(PASSWORD_HASH));
        s.create_user(&user).await.unwrap();
        if matches!(proved, Totp | RecoveryCode) {
            execute(raw, ENABLE_TOTP, &user.id).await;
        }
        let row = UserPasskey {
            id: PasskeyId::new(),
            user_id: user.id.clone(),
            label: "key".into(),
            credential_id: vec![n; 16],
            cose_alg: -7,
            passkey_json: PASSKEY.into(),
            last_used_at: None,
            created_at: T0,
        };
        s.create_passkey(&row).await.unwrap();
        Self {
            session: UserSession {
                id: SessionId::new(),
                user_id: user.id.clone(),
                token_hash: vec![n; 64],
                step_up_at: Some(T0 + 5),
                step_up_method: Some(proved.step_up_method().into()),
                expires_at: FAR_FUTURE,
                created_at: T0 + 5,
            },
            passkey: PasskeyUse {
                id: row.id,
                previous_json: PASSKEY.into(),
                next_json: PASSKEY_USED.into(),
            },
            user,
            proved,
        }
    }

    fn proof(&self) -> LoginProof<'_> {
        let code = |factor| LoginProof::Code {
            password_hash: PASSWORD_HASH,
            factor,
            totp_secret_enc: &[1],
        };
        let passkey = |password_hash| LoginProof::Passkey {
            used: &self.passkey,
            password_hash,
        };
        match self.proved {
            Password => LoginProof::Password {
                hash: PASSWORD_HASH,
            },
            Totp => code(MfaFactor::Totp),
            RecoveryCode => code(MfaFactor::RecoveryCode),
            Passkey => passkey(None),
            PasswordAndPasskey => passkey(Some(PASSWORD_HASH)),
        }
    }

    async fn attempt(&self, s: &SqliteStore) -> bool {
        s.create_session_with_proof(&self.session, &self.proof())
            .await
            .unwrap()
    }

    async fn session_exists(&self, s: &SqliteStore) -> bool {
        let found = s.get_session_by_hash(&self.session.token_hash, T0).await;
        found.unwrap().is_some()
    }

    /// The stored state and last use of the Passkey, if it still exists.
    async fn passkey(&self, s: &SqliteStore) -> Option<(String, Option<i64>)> {
        let mut rows = s.list_passkeys_for_user(&self.user.id).await.unwrap();
        rows.pop().map(|row| (row.passkey_json, row.last_used_at))
    }
}

/// A database that another connection can lock or tamper with.
async fn shared(db: &TempDb) -> (SqliteStore, sqlx::SqlitePool) {
    let store = SqliteStore::connect(&db.url()).await.unwrap();
    let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
    (store, raw)
}

async fn execute(raw: &sqlx::SqlitePool, sql: &'static str, user: &UserId) {
    let done = sqlx::query(sql).bind(user.as_str()).execute(raw).await;
    assert_eq!(done.unwrap().rows_affected(), 1, "{sql}");
}

const ENABLE_TOTP: &str = "INSERT INTO user_totp (user_id, suite_id, secret_enc, enabled, \
     created_at, enabled_at) VALUES (?, 'xchacha20poly1305-v1', x'01', 1, 1, 1)";

struct Change {
    name: &'static str,
    sql: &'static str,
    /// The proofs that no longer hold after it.
    ends: &'static [Proved],
}

const CHANGES: &[Change] = &[
    Change {
        name: "nothing that matters",
        sql: "UPDATE users SET display_name = 'New' WHERE id = ?",
        ends: &[],
    },
    Change {
        name: "User disabled",
        sql: "UPDATE users SET disabled_at = 1 WHERE id = ?",
        ends: &ALL,
    },
    Change {
        name: "password changed",
        sql: "UPDATE users SET password_hash = 'new' WHERE id = ?",
        ends: &[Password, Totp, RecoveryCode, PasswordAndPasskey],
    },
    Change {
        name: "password removed",
        sql: "UPDATE users SET password_hash = NULL WHERE id = ?",
        ends: &[Password, Totp, RecoveryCode, PasswordAndPasskey],
    },
    Change {
        name: "strong authentication required",
        sql: "UPDATE users SET require_strong_auth = 1 WHERE id = ?",
        ends: &[Password],
    },
    Change {
        name: "Passkey removed",
        sql: "DELETE FROM user_passkeys WHERE user_id = ?",
        ends: &[Passkey, PasswordAndPasskey],
    },
    Change {
        name: "Passkey state changed",
        sql: "UPDATE user_passkeys SET passkey_json = 'counter 9' WHERE user_id = ?",
        ends: &[Passkey, PasswordAndPasskey],
    },
];

/// Starts `login` while a transaction that made `change` is still open, so that a check made
/// before taking the write lock would see the account as it was.
///
/// Nothing tells when `login` starts to wait for the lock. If that takes longer than the
/// delay, the change simply comes first, with the same outcome.
async fn login_behind(
    s: &SqliteStore,
    raw: &sqlx::SqlitePool,
    sql: &'static str,
    login: &Login,
) -> bool {
    let mut writer = raw.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let query = sqlx::query(sql).bind(login.user.id.as_str());
    let done = query.execute(&mut *writer).await.unwrap();
    assert_eq!(done.rows_affected(), 1, "{sql}");
    let commit = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!login.session_exists(s).await, "did not wait: {sql}");
        writer.commit().await.unwrap();
    };
    tokio::join!(login.attempt(s), commit).0
}

#[tokio::test]
async fn a_change_since_the_proof_was_verified_ends_the_logins_that_relied_on_it() {
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    let mut n = 0;
    for change in CHANGES {
        for (proved, racing) in ALL.into_iter().flat_map(|p| [(p, false), (p, true)]) {
            n += 1;
            let login = Login::new(&s, &raw, n, proved).await;
            let case = format!("{proved:?}, {}, racing: {racing}", change.name);
            let created = if racing {
                login_behind(&s, &raw, change.sql, &login).await
            } else {
                execute(&raw, change.sql, &login.user.id).await;
                login.attempt(&s).await
            };
            let expected = !change.ends.contains(&proved);
            assert_eq!(created, expected, "{case}");
            assert_eq!(login.session_exists(&s).await, expected, "{case}");
            // Only a login may record the use of the Passkey, and only if it used it.
            let recorded = login.passkey(&s).await == Some((PASSKEY_USED.into(), Some(T0 + 5)));
            assert_eq!(recorded, expected && proved.uses_passkey(), "{case}");
        }
    }
}

/// Enrolling is not in `CHANGES`: the accounts of the code proofs already have TOTP.
#[tokio::test]
async fn enabling_totp_ends_only_the_password_alone() {
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    for (n, (proved, expected)) in [
        (Password, false),
        (Passkey, true),
        (PasswordAndPasskey, true),
    ]
    .into_iter()
    .enumerate()
    {
        let login = Login::new(&s, &raw, n as u8 + 1, proved).await;
        let created = login_behind(&s, &raw, ENABLE_TOTP, &login).await;
        assert_eq!(created, expected, "{proved:?}");
        assert_eq!(login.session_exists(&s).await, expected, "{proved:?}");
    }
}

#[tokio::test]
async fn a_code_ends_with_the_totp_enrollment_it_was_verified_against() {
    const FAILED_ATTEMPT: &str = "UPDATE user_totp SET failed_attempts = 1 WHERE user_id = ?";
    const REMOVED: &str = "DELETE FROM user_totp WHERE user_id = ?";
    const REPLACED: &str = "UPDATE user_totp SET secret_enc = x'02' WHERE user_id = ?";
    const NOT_CONFIRMED: &str = "UPDATE user_totp SET enabled = 0 WHERE user_id = ?";
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    let mut n = 0;
    for (sql, expected) in [
        (FAILED_ATTEMPT, true),
        (REMOVED, false),
        (REPLACED, false),
        (NOT_CONFIRMED, false),
    ] {
        for proved in [Totp, RecoveryCode] {
            n += 1;
            let login = Login::new(&s, &raw, n, proved).await;
            let created = login_behind(&s, &raw, sql, &login).await;
            assert_eq!(created, expected, "{proved:?}: {sql}");
            assert_eq!(
                login.session_exists(&s).await,
                expected,
                "{proved:?}: {sql}"
            );
        }
    }
}

#[tokio::test]
async fn only_one_login_can_change_a_passkey_from_the_same_state() {
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    for (n, proved) in [(1, Passkey), (2, PasswordAndPasskey)] {
        let login = Arc::new(Login::new(&s, &raw, n, proved).await);
        let mut tries = tokio::task::JoinSet::new();
        for hash in 0..8 {
            let (s, login) = (s.clone(), login.clone());
            let session = UserSession {
                id: SessionId::new(),
                token_hash: vec![n * 10 + hash; 64],
                ..login.session.clone()
            };
            tries.spawn(async move {
                let proof = login.proof();
                s.create_session_with_proof(&session, &proof).await.unwrap()
            });
        }
        let created = tries.join_all().await;
        assert_eq!(created.iter().filter(|ok| **ok).count(), 1, "{proved:?}");
    }
}

/// Without a sign counter there is nothing to compare: that each assertion is accepted once is
/// up to the caller, who uses up the challenge.
#[tokio::test]
async fn a_passkey_whose_state_does_not_change_can_log_in_again() {
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    let mut login = Login::new(&s, &raw, 1, Passkey).await;
    login.passkey.next_json = PASSKEY.into();
    assert!(login.attempt(&s).await);
    login.session.id = SessionId::new();
    login.session.token_hash = vec![2; 64];
    login.session.created_at = T0 + 9;
    assert!(login.attempt(&s).await);
    let stored = login.passkey(&s).await;
    assert_eq!(stored, Some((PASSKEY.into(), Some(T0 + 9))));
}

#[tokio::test]
async fn a_proof_is_only_good_for_the_user_and_step_up_it_is_about() {
    let db = TempDb::new();
    let (s, raw) = shared(&db).await;
    let mallory = Login::new(&s, &raw, 1, Passkey).await;
    let alice = Login::new(&s, &raw, 2, Passkey).await;

    // Another User's Passkey.
    let mut session = alice.session.clone();
    let proof = mallory.proof();
    assert!(!s.create_session_with_proof(&session, &proof).await.unwrap());
    assert_eq!(mallory.passkey(&s).await, Some((PASSKEY.into(), None)));

    // A User who does not exist.
    session.user_id = UserId::new();
    let proof = alice.proof();
    assert!(!s.create_session_with_proof(&session, &proof).await.unwrap());

    // A session that claims a stronger step-up than was proved.
    let password = LoginProof::Password {
        hash: PASSWORD_HASH,
    };
    for claimed in [Some("passkey".to_owned()), Some("oidc".to_owned()), None] {
        let session = UserSession {
            step_up_method: claimed,
            ..alice.session.clone()
        };
        let refused = s.create_session_with_proof(&session, &password).await;
        assert!(matches!(refused, Err(MastError::Validation(_))));
    }
    assert!(!alice.session_exists(&s).await);
}
