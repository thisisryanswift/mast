//! A login creates a session only if what the User proved still holds in the transaction that
//! creates it, whichever proof it was and whatever changed since it was verified.

mod common;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use mast_core::*;
use mast_store::*;

/// Of the User as each proof was verified; `CHANGES` replace them.
const PASSWORD_HASH: &str = "$argon2id$v=19$placeholder";
const PASSKEY: &str = "counter 1";
const PASSKEY_USED: &str = "counter 2";
const TOTP_SECRET: &[u8] = &[1];
/// Enrollment uses up step 1.
const TOTP_CODE: VerifiedCode = VerifiedCode::Totp { step: 2 };
const RECOVERY_HASH: [u8; 32] = [3; 32];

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

/// One User per case, set up so that `proved` is enough to log in.
struct Login {
    user: User,
    session: UserSession,
    passkey: PasskeyUse,
    recovery_code: VerifiedCode,
    proved: Proved,
}

impl Login {
    async fn new(s: &SqliteStore, n: u8, proved: Proved) -> Self {
        let user = user(&format!("user-{n}"));
        assert_eq!(user.password_hash.as_deref(), Some(PASSWORD_HASH));
        s.create_user(&user).await.unwrap();
        if matches!(proved, Totp | RecoveryCode) {
            enroll_totp(s, &user.id, TOTP_SECRET).await;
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
            recovery_code: VerifiedCode::RecoveryCode {
                hash: RECOVERY_HASH.to_vec(),
            },
            user,
            proved,
        }
    }

    fn proof(&self) -> LoginProof<'_> {
        let code = |code| LoginProof::Code {
            password_hash: PASSWORD_HASH,
            totp_secret_enc: TOTP_SECRET,
            code,
        };
        let passkey = |password_hash| LoginProof::Passkey {
            used: &self.passkey,
            password_hash,
        };
        match self.proved {
            Password => LoginProof::Password {
                hash: PASSWORD_HASH,
            },
            Totp => code(&TOTP_CODE),
            RecoveryCode => code(&self.recovery_code),
            Passkey => passkey(None),
            PasswordAndPasskey => passkey(Some(PASSWORD_HASH)),
        }
    }

    async fn attempt(&self, s: &SqliteStore) -> bool {
        s.create_session_with_proof(&self.session, &self.proof(), vec![])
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

fn pending_totp(user_id: &UserId, secret_enc: &[u8]) -> UserTotp {
    UserTotp {
        user_id: user_id.clone(),
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        secret_enc: secret_enc.to_vec(),
        enabled: false,
        last_used_step: None,
        setup_session_id: None,
        failed_attempts: 0,
        locked_until: None,
        created_at: T0,
        enabled_at: None,
    }
}

async fn enroll_totp(s: &SqliteStore, user_id: &UserId, secret_enc: &[u8]) {
    let pending = pending_totp(user_id, secret_enc);
    s.upsert_pending_totp(&pending).await.unwrap();
    let session = UserSession {
        id: SessionId::new(),
        user_id: user_id.clone(),
        token_hash: SessionId::new().as_str().as_bytes().to_vec(),
        step_up_at: None,
        step_up_method: None,
        expires_at: FAR_FUTURE,
        created_at: T0,
    };
    s.create_session(&session).await.unwrap();
    let codes = [UserMfaRecoveryCode {
        id: MfaRecoveryCodeId::new(),
        user_id: user_id.clone(),
        code_hash: RECOVERY_HASH.to_vec(),
        used_at: None,
        created_at: T0,
    }];
    let enabled = s.enable_user_totp_and_replace_recovery_codes(
        user_id,
        secret_enc,
        1,
        &codes,
        &session.id,
        T0,
        T0,
    );
    assert!(enabled.await.unwrap());
}

/// What can happen since the proof was verified, and which proofs then no longer hold.
const CHANGES: &[(UserChange, &[Proved])] = &[
    (UserChange::DisplayName("New"), &[]),
    (UserChange::Role(UserRole::Admin), &[]),
    (UserChange::Disabled, &ALL),
    (
        UserChange::PasswordHash(Some("new")),
        &[Password, Totp, RecoveryCode, PasswordAndPasskey],
    ),
    (
        UserChange::PasswordHash(None),
        &[Password, Totp, RecoveryCode, PasswordAndPasskey],
    ),
    (UserChange::StrongAuthRequired, &[Password]),
    (
        UserChange::PasskeyState("counter 9"),
        &[Passkey, PasswordAndPasskey],
    ),
    (UserChange::PasskeysDeleted, &[Passkey, PasswordAndPasskey]),
    // The first or another enrollment, depending on the proof.
    (
        UserChange::Totp {
            secret_enc: &[2],
            enabled: true,
        },
        &[Password, Totp, RecoveryCode],
    ),
    (
        UserChange::Totp {
            secret_enc: TOTP_SECRET,
            enabled: false,
        },
        &[Totp, RecoveryCode],
    ),
    (UserChange::TotpDeleted, &[Totp, RecoveryCode]),
];

/// Makes `change` to the User of `login` the way the server does, where it can.
async fn make(s: &SqliteStore, change: UserChange<'_>, login: &Login) {
    let id = &login.user.id;
    match change {
        UserChange::DisplayName(_)
        | UserChange::Role(_)
        | UserChange::Disabled
        | UserChange::PasswordHash(None) => {
            let held = s.hold_user_change(id, change).await.unwrap();
            held.commit().await.unwrap();
        }
        UserChange::PasswordHash(Some(hash)) => {
            let change = PasswordChange {
                user: login.user.clone(),
                new_password_hash: hash.into(),
                previous_pq_key: None,
                new_pq_key: UserPqKey {
                    user_id: id.clone(),
                    key_version: 1,
                    suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
                    public_key: "pub".into(),
                    kdf_params_json: "{}".into(),
                    encrypted_secret_key: vec![1; 8],
                    created_at: T0,
                    updated_at: T0,
                },
                keep_session: SessionId::new(),
                audit_event: audit_event("password changed"),
                now_ms: T0,
            };
            s.update_user_password_and_pq_key(change).await.unwrap();
        }
        UserChange::StrongAuthRequired => {
            let required = s.set_user_require_strong_auth(id, true, None, T0);
            required.await.unwrap();
        }
        UserChange::PasskeyState(json) => {
            let used = s.update_passkey_usage(&login.passkey.id, json, T0 + 1);
            used.await.unwrap();
        }
        UserChange::PasskeysDeleted => {
            assert!(s.delete_passkey(id, &login.passkey.id, T0).await.unwrap());
        }
        UserChange::Totp {
            secret_enc,
            enabled,
        } => {
            s.disable_user_mfa_offline(id, T0).await.unwrap();
            if enabled {
                enroll_totp(s, id, secret_enc).await;
            } else {
                let pending = pending_totp(id, secret_enc);
                s.upsert_pending_totp(&pending).await.unwrap();
            }
        }
        UserChange::TotpDeleted => {
            s.disable_user_mfa_offline(id, T0).await.unwrap();
        }
    }
}

/// Starts `login` while another connection has made `change` and not committed it, so that a
/// check made before taking the write lock would see the User as they were. Commits once the
/// login had time to get there, and is still waiting.
async fn attempt_during(s: &SqliteStore, change: UserChange<'_>, login: &Login) -> bool {
    let held = s.hold_user_change(&login.user.id, change).await.unwrap();
    let mut attempt = pin!(login.attempt(s));
    let early = tokio::time::timeout(Duration::from_millis(30), &mut attempt).await;
    assert!(early.is_err(), "did not wait for the lock: {change:?}");
    held.commit().await.unwrap();
    attempt.await
}

#[tokio::test]
async fn a_change_since_the_proof_was_verified_ends_the_logins_that_relied_on_it() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let mut n = 0;
    for (change, ends) in CHANGES {
        for (proved, racing) in ALL.into_iter().flat_map(|p| [(p, false), (p, true)]) {
            n += 1;
            let login = Login::new(&s, n, proved).await;
            let case = format!("{proved:?}, {change:?}, racing: {racing}");
            let created = if racing {
                attempt_during(&s, *change, &login).await
            } else {
                make(&s, *change, &login).await;
                login.attempt(&s).await
            };
            let expected = !ends.contains(&proved);
            assert_eq!(created, expected, "{case}");
            assert_eq!(login.session_exists(&s).await, expected, "{case}");
            // Only a login may record the use of the Passkey, and only if it used it.
            let recorded = login.passkey(&s).await == Some((PASSKEY_USED.into(), Some(T0 + 5)));
            assert_eq!(recorded, expected && proved.uses_passkey(), "{case}");
        }
    }
}

/// Otherwise anyone who knows the password could keep the User out by guessing codes.
#[tokio::test]
async fn a_wrong_code_does_not_end_a_login_whose_code_was_verified() {
    let s = store().await;
    for (n, proved) in [(1, Totp), (2, RecoveryCode)] {
        let login = Login::new(&s, n, proved).await;
        let failed = s
            .record_mfa_failure(&login.user.id, TOTP_SECRET, audit_event("wrong code"), T0)
            .await;
        assert_eq!(failed.unwrap(), Some((1, None)));
        assert!(login.attempt(&s).await, "{proved:?}");
    }
}

#[tokio::test]
async fn only_one_login_can_change_a_passkey_from_the_same_state() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    for (n, proved) in [(1, Passkey), (2, PasswordAndPasskey)] {
        let login = Arc::new(Login::new(&s, n, proved).await);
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
                s.create_session_with_proof(&session, &proof, vec![])
                    .await
                    .unwrap()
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
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let mut login = Login::new(&s, 1, Passkey).await;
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
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let mallory = Login::new(&s, 1, Passkey).await;
    let alice = Login::new(&s, 2, Passkey).await;

    // Another User's Passkey.
    let mut session = alice.session.clone();
    let proof = mallory.proof();
    assert!(
        !s.create_session_with_proof(&session, &proof, vec![])
            .await
            .unwrap()
    );
    assert_eq!(mallory.passkey(&s).await, Some((PASSKEY.into(), None)));

    // A User who does not exist.
    session.user_id = UserId::new();
    let proof = alice.proof();
    assert!(
        !s.create_session_with_proof(&session, &proof, vec![])
            .await
            .unwrap()
    );

    // A session that claims a stronger step-up than was proved.
    let password = LoginProof::Password {
        hash: PASSWORD_HASH,
    };
    for claimed in [Some("passkey".to_owned()), Some("oidc".to_owned()), None] {
        let session = UserSession {
            step_up_method: claimed,
            ..alice.session.clone()
        };
        let refused = s
            .create_session_with_proof(&session, &password, vec![])
            .await;
        assert!(matches!(refused, Err(MastError::Validation(_))));
    }
    assert!(!alice.session_exists(&s).await);
}
