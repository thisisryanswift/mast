mod common;

use common::*;
use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

const TABLES: [&str; 19] = [
    "users",
    "user_passkeys",
    "user_sessions",
    "vaults",
    "vault_key_wrappers",
    "services",
    "credentials",
    "oauth_pending_flows",
    "agents",
    "agent_tokens",
    "grants",
    "policy_rules",
    "approval_requests",
    "ephemeral_leases",
    "notification_channels",
    "audit_events",
    "audit_checkpoints",
    "audit_live_checkpoints",
    "approval_action_tokens",
];

#[tokio::test]
async fn file_store_migrates_every_table_as_strict_in_wal_mode() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    s.close().await;

    let mut conn = SqliteConnection::connect(&db.url()).await.unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    for table in TABLES {
        let strict: Option<i64> =
            sqlx::query_scalar("SELECT strict FROM pragma_table_list WHERE name = ?")
                .bind(table)
                .fetch_optional(&mut conn)
                .await
                .unwrap();
        assert_eq!(strict, Some(1), "table {table} must exist and be STRICT");
    }

    // STRICT rejects a TEXT value in an INTEGER column.
    let err = sqlx::query(
        "INSERT INTO users (id, username, display_name, role, created_at, updated_at) \
         VALUES ('u1', 'alice', 'Alice', 'member', 'not-a-number', 0)",
    )
    .execute(&mut conn)
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot store TEXT value in INTEGER column")
    );
}

#[tokio::test]
async fn reconnecting_to_existing_file_is_idempotent_and_keeps_data() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    s.create_user(&user("alice")).await.unwrap();
    s.close().await;

    let s = SqliteStore::connect(db.path.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(s.count_users().await.unwrap(), 1);
}

#[tokio::test]
async fn connect_rejects_memory_url() {
    let err = SqliteStore::connect("sqlite::memory:").await.unwrap_err();
    assert!(matches!(err, MastError::Validation(_)));
}

#[tokio::test]
async fn foreign_keys_are_enforced_and_map_to_validation() {
    let s = store().await;
    let err = s
        .create_vault(&vault(&UserId::new(), "orphan"))
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Validation(_)), "{err:?}");
}

#[tokio::test]
async fn unique_violations_map_to_conflict() {
    let s = store().await;
    s.create_user(&user("alice")).await.unwrap();
    let err = s.create_user(&user("alice")).await.unwrap_err();
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn restrict_prevents_deleting_vault_owner_and_cascades_vault_children() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    s.close().await;

    let mut conn = SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut conn)
        .await
        .unwrap();
    let err = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(f.user.id.as_str())
        .execute(&mut conn)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("FOREIGN KEY"));
    conn.close().await.unwrap();

    let s = SqliteStore::connect(&db.url()).await.unwrap();
    assert!(s.delete_vault(&f.vault.id).await.unwrap());
    assert!(s.get_service_by_id(&f.service.id).await.unwrap().is_none());
    assert!(s.get_grant_by_id(&f.grant.id).await.unwrap().is_none());
}

#[tokio::test]
async fn the_cimd_migration_keeps_registered_clients_and_names_their_codes() {
    let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    for sql in [
        include_str!("../migrations/0001_initial.sql"),
        include_str!("../migrations/0002_slices_3_and_4.sql"),
        "INSERT INTO users (id, username, display_name, role, created_at, updated_at)
         VALUES ('u', 'alice', 'Alice', 'member', 0, 0);
         INSERT INTO agents (id, owner_user_id, slug, display_name, created_at, updated_at)
         VALUES ('a', 'u', 'agent', 'Agent', 0, 0);
         INSERT INTO inbound_oauth_clients VALUES ('c', 'mast_oc_1', 'App', '[]', 0);
         INSERT INTO inbound_oauth_codes
         VALUES (x'01', 'mast_oc_1', 'a', 'u', 'https://app.example.test/cb', 'c', 1, 0);",
        include_str!("../migrations/0006_inbound_oauth_cimd.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    }
    let row: (String, Option<i64>, String) = sqlx::query_as(
        "SELECT client_kind, cached_until, codes.client_name FROM inbound_oauth_codes codes
         JOIN inbound_oauth_clients USING (client_id)",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(row, ("dcr".into(), None, "App".into()));
}

#[tokio::test]
async fn the_full_args_migration_ends_what_can_no_longer_be_reviewed_and_keeps_history() {
    let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    let mut setup = String::from(
        "INSERT INTO users (id, username, display_name, role, created_at, updated_at)
         VALUES ('u', 'alice', 'Alice', 'member', 0, 0);
         INSERT INTO vaults (id, owner_user_id, slug, display_name, lock_policy, created_at, updated_at)
         VALUES ('v', 'u', 'v', 'V', 'auto_unlock', 0, 0);
         INSERT INTO services (id, vault_id, slug, display_name, service_kind, auth_mode, created_at, updated_at)
         VALUES ('s', 'v', 's', 'S', 'mcp_remote', 'none', 0, 0);
         INSERT INTO agents (id, owner_user_id, slug, display_name, created_at, updated_at)
         VALUES ('a', 'u', 'agent', 'Agent', 0, 0);
         INSERT INTO grants (id, agent_id, service_id, granted_by_user_id, created_at, updated_at)
         VALUES ('g', 'a', 's', 'u', 0, 0);",
    );
    const URI: &str = "https://example.com/private/report.pdf?token=legacy_uri_marker_7x9q";
    let statuses = ["pending", "approved", "denied", "expired", "consumed"];
    for (n, status) in statuses.into_iter().enumerate() {
        // Each status once for a tool and once for a resource, summarized as versions before
        // this one did.
        for (id, capability, summary) in [
            (
                status.to_owned(),
                "c".to_owned(),
                r#"{"body":"legacy_body_marker_7x9q"}"#.to_owned(),
            ),
            (
                format!("{status}-uri"),
                format!("resource:{URI}"),
                format!(r#"{{"uri":"{URI}"}}"#),
            ),
        ] {
            setup += &format!(
                "INSERT INTO approval_requests (id, grant_id, agent_id, service_id, approver_user_id,
                     capability, call_hash, sanitized_args_json, status, decided_at, expires_at, created_at)
                 VALUES ('{id}', 'g', 'a', 's', 'u', '{capability}', x'00', '{summary}', '{status}', 5, 9, 0);"
            );
        }
        setup += &format!(
            "INSERT INTO approval_action_tokens
             VALUES ('t-{status}', x'0{n}', '{status}', 'u', 'approve_once', x'00', 9, NULL, 0);"
        );
    }
    setup += &format!(
        "INSERT INTO ephemeral_leases VALUES ('once', 'approved', 'g', 'c', x'00', 1, 9, NULL, 0);
         INSERT INTO ephemeral_leases VALUES ('ttl', 'approved', 'g', 'c', NULL, NULL, 9, NULL, 0);
         INSERT INTO ephemeral_leases VALUES ('uri', 'approved', 'g', 'resource:{URI}', NULL, NULL, 9, NULL, 0);
         INSERT INTO ephemeral_leases VALUES ('old', 'approved', 'g', 'resource:{URI}', x'00', 0, 9, 3, 0);"
    );
    for sql in [
        include_str!("../migrations/0001_initial.sql"),
        include_str!("../migrations/0002_slices_3_and_4.sql"),
        include_str!("../migrations/0003_shared_vaults_and_parity.sql"),
        include_str!("../migrations/0004_approval_action_tokens.sql"),
        include_str!("../migrations/0005_user_mfa.sql"),
        include_str!("../migrations/0006_inbound_oauth_cimd.sql"),
        &setup,
        include_str!("../migrations/0007_approval_full_args.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    }
    // Every column of both tables, as text.
    let texts: Vec<(String,)> = sqlx::query_as(
        "SELECT capability || sanitized_args_json || quote(full_args_enc) FROM approval_requests
         UNION ALL SELECT capability FROM ephemeral_leases",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(texts.len(), 14);
    for (text,) in &texts {
        assert!(
            !text.contains("marker") && !text.contains("report"),
            "{text}"
        );
    }
    let resources: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_requests
         WHERE capability = 'resource:[redacted]' AND sanitized_args_json = '{}' AND decided_at = 5",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(resources, 5);
    let rows: Vec<(String, String, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT id, status, full_args_enc FROM approval_requests WHERE capability = 'c' ORDER BY rowid")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    let expected = statuses.map(|status| {
        let now = if status == "pending" {
            "expired"
        } else {
            status
        };
        (status.to_owned(), now.to_owned(), None)
    });
    assert_eq!(rows, expected);
    let usable: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM approval_action_tokens WHERE used_at IS NULL")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(usable, 0);
    let leases: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM ephemeral_leases WHERE revoked_at IS NULL")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(leases, [("ttl".to_owned(),)]);
}

#[tokio::test]
async fn migration_0011_preserves_unsigned_pre_v11_archive_checkpoints_and_creates_strict_live_table()
 {
    let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    for sql in [
        include_str!("../migrations/0001_initial.sql"),
        include_str!("../migrations/0002_slices_3_and_4.sql"),
        include_str!("../migrations/0003_shared_vaults_and_parity.sql"),
        include_str!("../migrations/0004_approval_action_tokens.sql"),
        include_str!("../migrations/0005_user_mfa.sql"),
        include_str!("../migrations/0006_inbound_oauth_cimd.sql"),
        include_str!("../migrations/0007_approval_full_args.sql"),
        include_str!("../migrations/0008_audit_scale.sql"),
        include_str!("../migrations/0009_token_attribution.sql"),
        include_str!("../migrations/0010_approval_modes.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_checkpoints (seq, event_hash, archived_count, archive_sha256, archived_at)
         VALUES (10, zeroblob(64), 10, zeroblob(32), 1700000000000)",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../migrations/0011_signed_audit_checkpoints.sql"
    ))
    .execute(&mut conn)
    .await
    .unwrap();

    let strict: Option<i64> = sqlx::query_scalar(
        "SELECT strict FROM pragma_table_list WHERE name = 'audit_live_checkpoints'",
    )
    .fetch_optional(&mut conn)
    .await
    .unwrap();
    assert_eq!(strict, Some(1));

    let row = sqlx::query(
        "SELECT seq, suite_id, key_id, public_key, signature, signed_at
         FROM audit_checkpoints WHERE seq = 10",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(sqlx::Row::get::<i64, _>(&row, "seq"), 10);
    assert_eq!(sqlx::Row::get::<Option<String>, _>(&row, "suite_id"), None);
    assert_eq!(sqlx::Row::get::<Option<String>, _>(&row, "key_id"), None);
    assert_eq!(
        sqlx::Row::get::<Option<String>, _>(&row, "public_key"),
        None
    );
    assert_eq!(
        sqlx::Row::get::<Option<Vec<u8>>, _>(&row, "signature"),
        None
    );
    assert_eq!(sqlx::Row::get::<Option<i64>, _>(&row, "signed_at"), None);
}
