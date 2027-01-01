//! Management writes that belong together: a Notification Channel or a Service, its Credentials,
//! and their Audit Event are stored all at once or not at all.

mod common;

use common::*;
use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

/// A file-backed Store, so that a second connection can make writes fail.
struct World {
    store: SqliteStore,
    admin: User,
    member: User,
    vault: Vault,
    db: TempDb,
}

impl World {
    async fn new() -> Self {
        let db = TempDb::new();
        let store = SqliteStore::connect(&db.url()).await.unwrap();
        let admin = User {
            role: UserRole::Admin,
            ..user("alice")
        };
        let member = user("bob");
        store.create_user(&admin).await.unwrap();
        store.create_user(&member).await.unwrap();
        let vault = vault(&admin.id, "personal");
        store.create_vault(&vault).await.unwrap();
        Self {
            store,
            admin,
            member,
            vault,
            db,
        }
    }

    async fn sql(&self, statement: &str) {
        let mut conn = SqliteConnection::connect(&self.db.url()).await.unwrap();
        sqlx::query(statement).execute(&mut conn).await.unwrap();
    }

    /// Makes every later insert into `table` fail.
    async fn break_inserts(&self, table: &str) {
        self.sql(&format!(
            "CREATE TRIGGER fault BEFORE INSERT ON {table} \
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END"
        ))
        .await;
    }

    async fn repair(&self) {
        self.sql("DROP TRIGGER fault").await;
    }

    async fn event_types(&self) -> Vec<String> {
        let events = self.store.list_all_audit_events_ordered().await.unwrap();
        assert_valid_chain(&events);
        events.into_iter().map(|event| event.event_type).collect()
    }

    async fn stored_channel(&self, id: &NotificationChannelId) -> Option<NotificationChannel> {
        self.store.get_notification_channel(id).await.unwrap()
    }

    async fn stored_credentials(&self, service: &Service) -> Vec<Credential> {
        self.store
            .list_credentials_for_service(&service.id)
            .await
            .unwrap()
    }
}

fn channel(owner: &User) -> NotificationChannel {
    NotificationChannel {
        id: NotificationChannelId::new(),
        user_id: owner.id.clone(),
        kind: NotificationChannelKind::Ntfy,
        display_name: "phone".into(),
        config_enc: vec![7; 40],
        enabled: true,
        created_at: T0,
        updated_at: T0,
    }
}

fn update(expected: &NotificationChannel, channel: NotificationChannel) -> ChannelUpdate {
    ChannelUpdate {
        actor: expected.user_id.clone(),
        requires_admin: false,
        expected: expected.clone(),
        channel,
        audit_event: audit_event("updated"),
    }
}

fn credential(service: &Service, kind: CredentialKind, ciphertext: u8) -> Credential {
    Credential {
        id: CredentialId::new(),
        vault_id: service.vault_id.clone(),
        service_id: service.id.clone(),
        credential_kind: kind,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: vec![1; 72],
        ciphertext: vec![ciphertext; 64],
        expires_at: None,
        created_at: T0,
        updated_at: T0,
    }
}

fn http_service(vault: &Vault) -> Service {
    Service {
        service_kind: ServiceKind::HttpUpstream,
        mcp_transport: None,
        auth_mode: AuthMode::StaticBearer,
        ..service(&vault.id, "api")
    }
}

fn new_service(actor: &User, service: &Service, credentials: Vec<Credential>) -> NewService {
    NewService {
        actor: actor.id.clone(),
        requires_admin: false,
        service: service.clone(),
        credentials,
    }
}

fn rotation(actor: &User, service: &Service, credentials: Vec<Credential>) -> CredentialRotation {
    CredentialRotation {
        actor: actor.id.clone(),
        expected_service_revision: None,
        service: service.clone(),
        config_json: None,
        credentials,
        now_ms: T0 + 5,
    }
}

#[tokio::test]
async fn a_stale_channel_update_conflicts_even_within_the_same_millisecond() {
    let w = World::new().await;
    let loaded = channel(&w.member);
    w.store.create_notification_channel(&loaded).await.unwrap();

    // One request rotates the token, and another renames the channel as it was before. Both use
    // the same clock reading.
    let rotated = NotificationChannel {
        config_enc: vec![8; 40],
        ..loaded.clone()
    };
    let renamed = NotificationChannel {
        display_name: "work phone".into(),
        ..loaded.clone()
    };
    let first = w
        .store
        .update_notification_channel_with_audit(update(&loaded, rotated.clone()));
    first.await.unwrap();
    let second = w
        .store
        .update_notification_channel_with_audit(update(&loaded, renamed))
        .await;
    assert!(matches!(second, Err(MastError::Conflict(_))), "{second:?}");
    let stored = w.stored_channel(&loaded.id).await.unwrap();
    assert_eq!(stored.config_enc, rotated.config_enc);
    assert_eq!(stored.display_name, "phone");
    assert_eq!(w.event_types().await.len(), 1);

    // Each field that an update can change counts.
    for stale in [
        NotificationChannel {
            display_name: "other".into(),
            ..stored.clone()
        },
        NotificationChannel {
            enabled: false,
            ..stored.clone()
        },
        NotificationChannel {
            updated_at: T0 + 1,
            ..stored.clone()
        },
    ] {
        let refused = w
            .store
            .update_notification_channel_with_audit(update(&stale, stored.clone()))
            .await;
        assert!(matches!(refused, Err(MastError::Conflict(_))), "{stale:?}");
    }
}

#[tokio::test]
async fn of_concurrent_channel_updates_from_one_snapshot_one_wins() {
    let w = World::new().await;
    let loaded = channel(&w.member);
    w.store.create_notification_channel(&loaded).await.unwrap();
    let attempts = (0..8u8).map(|i| {
        let next = NotificationChannel {
            config_enc: vec![100 + i; 40],
            ..loaded.clone()
        };
        let mut change = update(&loaded, next);
        change.audit_event = audit_event("concurrent");
        let store = w.store.clone();
        tokio::spawn(async move { store.update_notification_channel_with_audit(change).await })
    });
    let mut won = 0;
    for attempt in attempts.collect::<Vec<_>>() {
        match attempt.await.unwrap() {
            Ok(()) => won += 1,
            Err(MastError::Conflict(_)) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(won, 1);
    assert_eq!(w.event_types().await.len(), 1);
}

#[tokio::test]
async fn a_channel_never_changes_without_its_audit_event() {
    let w = World::new().await;
    let existing = channel(&w.member);
    w.store
        .create_notification_channel(&existing)
        .await
        .unwrap();
    let added = channel(&w.member);
    let create = NewChannel {
        channel: added.clone(),
        requires_admin: false,
        audit_event: audit_event("created"),
    };
    let disabled = NotificationChannel {
        enabled: false,
        ..existing.clone()
    };

    w.break_inserts("audit_events").await;
    let created = w
        .store
        .create_notification_channel_with_audit(create.clone())
        .await;
    assert!(created.is_err());
    let updated = w
        .store
        .update_notification_channel_with_audit(update(&existing, disabled.clone()))
        .await;
    assert!(updated.is_err());
    let deleted = w
        .store
        .delete_notification_channel_with_audit(&existing.id, &w.member.id, T0)
        .await;
    assert!(deleted.is_err());
    assert!(w.stored_channel(&added.id).await.is_none());
    assert!(w.stored_channel(&existing.id).await.unwrap().enabled);

    w.repair().await;
    w.store
        .create_notification_channel_with_audit(create)
        .await
        .unwrap();
    w.store
        .update_notification_channel_with_audit(update(&existing, disabled))
        .await
        .unwrap();
    for (expected, events) in [(true, 3), (false, 3)] {
        let deleted = w
            .store
            .delete_notification_channel_with_audit(&existing.id, &w.member.id, T0)
            .await;
        assert_eq!(deleted.unwrap(), expected);
        assert_eq!(w.event_types().await.len(), events);
    }
    let types = w.event_types().await;
    assert_eq!(types[2], "notification.channel_deleted");
}

#[tokio::test]
async fn channel_writes_check_the_user_again() {
    let w = World::new().await;
    let create = |owner: &User, requires_admin| NewChannel {
        channel: channel(owner),
        requires_admin,
        audit_event: audit_event("created"),
    };
    let refused = w
        .store
        .create_notification_channel_with_audit(create(&w.member, true))
        .await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    let allowed = create(&w.admin, true);
    w.store
        .create_notification_channel_with_audit(allowed.clone())
        .await
        .unwrap();

    // Demoted after the server had checked the request.
    let loaded = allowed.channel;
    w.sql("UPDATE users SET role = 'member'").await;
    let renamed = NotificationChannel {
        display_name: "renamed".into(),
        ..loaded.clone()
    };
    let mut change = update(&loaded, renamed.clone());
    change.requires_admin = true;
    let refused = w.store.update_notification_channel_with_audit(change).await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    // What needs no Admin still works.
    w.store
        .update_notification_channel_with_audit(update(&loaded, renamed.clone()))
        .await
        .unwrap();

    // Another User's channel does not exist, whoever asks.
    let mut foreign = update(&renamed, renamed.clone());
    foreign.actor = w.member.id.clone();
    let missing = w
        .store
        .update_notification_channel_with_audit(foreign)
        .await;
    assert!(matches!(missing, Err(MastError::NotFound(_))));
    let deleted = w
        .store
        .delete_notification_channel_with_audit(&loaded.id, &w.member.id, T0)
        .await;
    assert!(!deleted.unwrap());

    w.sql("UPDATE users SET disabled_at = 1").await;
    let refused = w
        .store
        .delete_notification_channel_with_audit(&loaded.id, &w.admin.id, T0)
        .await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    let refused = w
        .store
        .create_notification_channel_with_audit(create(&w.admin, false))
        .await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    assert_eq!(w.event_types().await.len(), 2);
}

#[tokio::test]
async fn a_service_is_created_with_its_credentials_and_audit_event_or_not_at_all() {
    let w = World::new().await;
    let service = http_service(&w.vault);
    let credentials = vec![
        credential(&service, CredentialKind::StaticSecret, 1),
        credential(&service, CredentialKind::GenericLogin, 2),
    ];
    let new = new_service(&w.admin, &service, credentials);
    let nothing_stored = async || {
        let found = w.store.get_service_by_id(&service.id).await.unwrap();
        assert!(found.is_none());
        assert!(w.stored_credentials(&service).await.is_empty());
        assert!(w.event_types().await.is_empty());
    };

    for table in ["credentials", "audit_events"] {
        w.break_inserts(table).await;
        let failed = w.store.create_service_with_credentials(new.clone()).await;
        assert!(failed.is_err(), "{table}");
        nothing_stored().await;
        w.repair().await;
    }

    let mut stale_key = new.clone();
    stale_key.credentials[1].key_version = 2;
    let refused = w.store.create_service_with_credentials(stale_key).await;
    assert!(matches!(refused, Err(MastError::Conflict(_))));
    let mut foreign = new.clone();
    foreign.credentials[1].service_id = ServiceId::new();
    let refused = w.store.create_service_with_credentials(foreign).await;
    assert!(matches!(refused, Err(MastError::Validation(_))));
    let mut stranger = new.clone();
    stranger.actor = w.member.id.clone();
    let refused = w.store.create_service_with_credentials(stranger).await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    nothing_stored().await;

    w.store
        .create_service_with_credentials(new.clone())
        .await
        .unwrap();
    assert_eq!(w.stored_credentials(&service).await.len(), 2);
    assert_eq!(w.event_types().await, ["service.created"]);

    // The slug is taken, so the Credentials of the second Service are not kept either.
    let second = http_service(&w.vault);
    let secret = credential(&second, CredentialKind::StaticSecret, 3);
    let refused = w
        .store
        .create_service_with_credentials(new_service(&w.admin, &second, vec![secret]))
        .await;
    assert!(matches!(refused, Err(MastError::Conflict(_))));
    assert!(w.stored_credentials(&second).await.is_empty());
    assert_eq!(w.event_types().await.len(), 1);
}

#[tokio::test]
async fn a_service_with_private_egress_needs_someone_who_is_still_an_admin() {
    let w = World::new().await;
    let service = http_service(&w.vault);
    let mut new = new_service(&w.admin, &service, Vec::new());
    new.requires_admin = true;
    w.sql("UPDATE users SET role = 'member'").await;
    let refused = w.store.create_service_with_credentials(new.clone()).await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    w.sql("UPDATE users SET role = 'admin'").await;
    w.store.create_service_with_credentials(new).await.unwrap();
}

#[tokio::test]
async fn a_rotation_replaces_credentials_settings_and_audits_or_changes_nothing() {
    let w = World::new().await;
    let service = http_service(&w.vault);
    let old = credential(&service, CredentialKind::StaticSecret, 1);
    w.store
        .create_service_with_credentials(new_service(&w.admin, &service, vec![old.clone()]))
        .await
        .unwrap();
    let mut change = rotation(
        &w.admin,
        &service,
        vec![
            credential(&service, CredentialKind::StaticSecret, 2),
            credential(&service, CredentialKind::GenericLogin, 3),
        ],
    );
    change.config_json = Some(r#"{"inject_header":"x-key"}"#.into());
    change.expected_service_revision = Some(service_revision(&service));
    let unchanged = async |what: &str| {
        let stored = w.store.get_service_by_id(&service.id).await.unwrap();
        let stored = stored.unwrap();
        assert_eq!(stored.config_json, service.config_json, "{what}");
        assert_eq!(stored.updated_at, service.updated_at, "{what}");
        let credentials = w.stored_credentials(&service).await;
        assert_eq!(credentials.len(), 1, "{what}");
        assert_eq!(credentials[0].ciphertext, old.ciphertext, "{what}");
        assert_eq!(w.event_types().await.len(), 1, "{what}");
    };

    w.break_inserts("audit_events").await;
    assert!(w.store.rotate_credentials(change.clone()).await.is_err());
    w.repair().await;
    unchanged("audit failure").await;

    let stale = |edit: &dyn Fn(&mut CredentialRotation)| {
        let mut change = change.clone();
        edit(&mut change);
        change
    };
    for (what, change) in [
        (
            "revision",
            stale(&|c| c.expected_service_revision = Some("stale".into())),
        ),
        (
            "endpoint",
            stale(&|c| c.service.upstream_url = Some("https://old.example.com/".into())),
        ),
        (
            "settings",
            stale(&|c| c.service.config_json = r#"{"a":1}"#.into()),
        ),
        (
            "auth mode",
            stale(&|c| c.service.auth_mode = AuthMode::StaticHeader),
        ),
        ("Vault Key", stale(&|c| c.credentials[1].key_version = 9)),
    ] {
        let refused = w.store.rotate_credentials(change).await;
        assert!(matches!(refused, Err(MastError::Conflict(_))), "{what}");
        unchanged(what).await;
    }
    let refused = w
        .store
        .rotate_credentials(stale(&|c| c.actor = w.member.id.clone()))
        .await;
    assert!(matches!(refused, Err(MastError::Forbidden(_))));
    for credentials in [
        Vec::new(),
        vec![credential(&service, CredentialKind::Oauth21Tokens, 4)],
    ] {
        let refused = w
            .store
            .rotate_credentials(stale(&|c| c.credentials = credentials.clone()))
            .await;
        assert!(matches!(refused, Err(MastError::Validation(_))));
    }
    unchanged("refusals").await;

    let saved = w.store.rotate_credentials(change).await.unwrap();
    assert_eq!(saved.config_json, r#"{"inject_header":"x-key"}"#);
    assert_eq!(saved.updated_at, T0 + 5);
    let credentials = w.stored_credentials(&service).await;
    assert_eq!(credentials.len(), 2);
    let secret = credentials
        .iter()
        .find(|c| c.credential_kind == CredentialKind::StaticSecret)
        .unwrap();
    assert_eq!(secret.ciphertext, vec![2; 64]);
    assert_eq!(secret.id, old.id, "a replaced Credential keeps its ID");
    assert_eq!(
        w.event_types().await,
        ["service.created", "credential.rotated"]
    );
}
