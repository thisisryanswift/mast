//! The Credential slots as the gateway and the brokers use them.

use std::sync::Arc;
use std::time::Duration;

use mast_access::credential::CredentialSlots;
use mast_core::*;
use mast_crypto::{
    EnvelopeAad, Key256, SealedRecord, VaultKeyRing, decrypt_record, encrypt_record,
};
use mast_store::*;
use serde_json::{Value, json};

const KIND: CredentialKind = CredentialKind::StaticSecret;
const SECRET: &str = "slot-secret-value";

struct Fixture {
    store: Arc<SqliteStore>,
    keyring: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<SqliteStore>>,
    vault: Vault,
    key: Key256,
    service: Service,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_auto_lock(None).await
    }

    async fn with_auto_lock(auto_lock_seconds: Option<i64>) -> Self {
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let user = User {
            id: UserId::new(),
            username: "owner".into(),
            display_name: "Owner".into(),
            email: None,
            password_hash: None,
            role: UserRole::Admin,
            require_strong_auth: false,
            disabled_at: None,
            created_at: 1,
            updated_at: 1,
        };
        store.create_user(&user).await.unwrap();
        let vault = Vault {
            id: VaultId::new(),
            owner_user_id: user.id,
            slug: "work".into(),
            display_name: "Work".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds,
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: 1,
            updated_at: 1,
        };
        store.create_vault(&vault).await.unwrap();
        let key = Key256::generate();
        keyring.unlock(&vault, key.clone());
        let service = service(&vault, "first");
        store.create_service(&service).await.unwrap();
        Self {
            slots: Arc::new(CredentialSlots::new(store.clone(), keyring.clone())),
            store,
            keyring,
            vault,
            key,
            service,
        }
    }

    async fn put(&self, payload: &Value) -> MastResult<Credential> {
        let guard = self.slots.lock(&self.service.id).await;
        self.slots
            .store(&guard, &self.service, KIND, payload, None, now_ms())
            .await
    }

    async fn load(&self) -> MastResult<Option<(Credential, Value)>> {
        self.slots.load(&self.service, KIND).await
    }
}

fn service(vault: &Vault, slug: &str) -> Service {
    Service {
        id: ServiceId::new(),
        vault_id: vault.id.clone(),
        slug: slug.into(),
        display_name: slug.into(),
        service_kind: ServiceKind::HttpUpstream,
        upstream_url: Some("https://api.example.test/".into()),
        mcp_transport: None,
        auth_mode: AuthMode::StaticBearer,
        config_json: "{}".into(),
        audit_redaction_mode: AuditRedactionMode::KeysOnly,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: 1,
        updated_at: 1,
    }
}

/// The binding of a slot, written out instead of taken from the code under test.
fn slot_aad<'a>(service: &'a Service, key_version: u32) -> EnvelopeAad<'a> {
    EnvelopeAad {
        schema_v: 1,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        vault_id: service.vault_id.as_str(),
        record_id: service.id.as_str(),
        key_version,
        field: "static_secret",
    }
}

#[tokio::test]
async fn a_stored_credential_is_an_envelope_bound_to_its_slot() {
    let f = Fixture::new().await;
    let first = f.put(&json!({"value": SECRET})).await.unwrap();
    assert_eq!(first.suite_id, CryptoSuiteId::XChaCha20Poly1305V1);
    assert_eq!(first.key_version, 1);
    assert!(!String::from_utf8_lossy(&first.ciphertext).contains(SECRET));
    let sealed = SealedRecord {
        wrapped_dek: first.wrapped_dek.clone(),
        ciphertext: first.ciphertext.clone(),
    };
    let plaintext = decrypt_record(&f.key, &slot_aad(&f.service, 1), &sealed).unwrap();
    let expected = format!(r#"{{"value":"{SECRET}"}}"#);
    assert_eq!(plaintext.expose_secret(), expected.as_bytes());

    // There is one Credential per slot, and replacing it keeps its identity.
    let second = f.put(&json!({"value": "replaced"})).await.unwrap();
    assert_eq!(second.id, first.id);
    let (credential, payload) = f.load().await.unwrap().unwrap();
    assert_eq!(credential.id, first.id);
    assert_eq!(payload, json!({"value": "replaced"}));
}

#[tokio::test]
async fn a_credential_sealed_elsewhere_with_the_same_binding_can_be_read() {
    let f = Fixture::new().await;
    let sealed = encrypt_record(&f.key, &slot_aad(&f.service, 1), br#"{"value":"old"}"#).unwrap();
    let credential = Credential {
        id: CredentialId::new(),
        vault_id: f.vault.id.clone(),
        service_id: f.service.id.clone(),
        credential_kind: KIND,
        suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
        key_version: 1,
        wrapped_dek: sealed.wrapped_dek,
        ciphertext: sealed.ciphertext,
        expires_at: None,
        created_at: 1,
        updated_at: 1,
    };
    let url = f.service.upstream_url.as_deref();
    f.store.upsert_credential(&credential, url).await.unwrap();
    let (_, payload) = f.load().await.unwrap().unwrap();
    assert_eq!(payload, json!({"value": "old"}));
}

#[tokio::test]
async fn a_locked_vault_refuses_every_use_even_of_an_empty_slot() {
    for filled in [false, true] {
        let f = Fixture::new().await;
        let payload = json!({"value": SECRET});
        if filled {
            f.put(&payload).await.unwrap();
        }
        f.keyring.lock(&f.vault.id);
        let guard = f.slots.lock(&f.service.id).await;
        let sealed = f
            .slots
            .seal(&guard, &f.service, KIND, &payload, None, now_ms());
        drop(guard);
        let peeked = f.slots.peek::<Value>(&f.service, KIND).await;
        if let Some(sealed) = f.slots.find(&f.service, KIND).await.unwrap() {
            let opened = f.slots.peek_sealed::<Value>(&sealed);
            assert!(matches!(opened, Err(MastError::VaultLocked(_))));
        }
        let errors = [
            f.load().await.err(),
            peeked.err(),
            sealed.err(),
            f.put(&payload).await.err(),
        ];
        for error in errors {
            assert!(
                matches!(error, Some(MastError::VaultLocked(_))),
                "{error:?}"
            );
        }
        // The sealed row can still be found, for example to name it in an Audit Event.
        let found = f.slots.find(&f.service, KIND).await.unwrap();
        assert_eq!(found.is_some(), filled);
        if let Some(found) = found {
            let opened = f.slots.open::<Value>(&found);
            assert!(matches!(opened, Err(MastError::VaultLocked(_))));
        }
    }
}

#[tokio::test]
async fn an_envelope_moved_to_another_slot_or_key_does_not_open() {
    let f = Fixture::new().await;
    let stored = f.put(&json!({"value": SECRET})).await.unwrap();
    let refused = |slots: &CredentialSlots<SqliteStore>, credential: &Credential| {
        let error = slots.open::<Value>(credential).unwrap_err();
        assert!(matches!(error, MastError::Crypto(_)), "{error:?}");
        assert!(!error.to_string().contains(SECRET));
    };

    let mut other_service = stored.clone();
    other_service.service_id = ServiceId::new();
    refused(&f.slots, &other_service);
    let mut other_kind = stored.clone();
    other_kind.credential_kind = CredentialKind::GenericLogin;
    refused(&f.slots, &other_kind);

    // Also when the Store itself serves the envelope from the wrong row.
    let second = service(&f.vault, "second");
    f.store.create_service(&second).await.unwrap();
    let mut copied = stored.clone();
    copied.id = CredentialId::new();
    copied.service_id = second.id.clone();
    let url = second.upstream_url.as_deref();
    f.store.upsert_credential(&copied, url).await.unwrap();
    let loaded = f.slots.load::<Value>(&second, KIND).await;
    assert!(matches!(loaded, Err(MastError::Crypto(_))));

    let keyring = Arc::new(VaultKeyRing::new());
    keyring.unlock(&f.vault, Key256::generate());
    refused(&CredentialSlots::new(f.store.clone(), keyring), &stored);
}

#[tokio::test]
async fn a_payload_of_another_shape_is_refused_without_quoting_it() {
    #[derive(Debug, serde::Deserialize)]
    struct Expected {
        #[serde(rename = "value")]
        _value: u32,
    }
    let f = Fixture::new().await;
    f.put(&json!({"value": SECRET})).await.unwrap();
    let error = f
        .slots
        .load::<Expected>(&f.service, KIND)
        .await
        .unwrap_err();
    assert!(matches!(error, MastError::Crypto(_)));
    assert!(!format!("{error} {error:?}").contains(SECRET));
}

#[tokio::test]
async fn writes_need_the_lock_of_the_same_service_and_slots() {
    let f = Fixture::new().await;
    let elsewhere = CredentialSlots::new(f.store.clone(), f.keyring.clone());
    let _held = f.slots.lock(&f.service.id).await;
    for guard in [
        f.slots.lock(&ServiceId::new()).await,
        elsewhere.lock(&f.service.id).await,
    ] {
        let payload = json!({"value": SECRET});
        let stored = f
            .slots
            .store(&guard, &f.service, KIND, &payload, None, now_ms())
            .await;
        assert!(matches!(stored, Err(MastError::Internal(_))));
        let sealed = f
            .slots
            .seal(&guard, &f.service, KIND, &payload, None, now_ms());
        assert!(matches!(sealed, Err(MastError::Internal(_))));
    }
    assert!(f.load().await.unwrap().is_none());
}

#[tokio::test]
async fn the_lock_excludes_only_the_same_service() {
    let f = Fixture::new().await;
    let short = Duration::from_millis(20);
    let guard = f.slots.lock(&f.service.id).await;
    let same = tokio::time::timeout(short, f.slots.lock(&f.service.id)).await;
    assert!(same.is_err());
    let other = tokio::time::timeout(short, f.slots.lock(&ServiceId::new())).await;
    assert!(other.is_ok());
    drop(guard);
    let released = tokio::time::timeout(short, f.slots.lock(&f.service.id)).await;
    assert!(released.is_ok());
}

#[tokio::test]
async fn only_peeking_leaves_the_idle_timer_running() {
    for (way, stays_unlocked) in [
        ("peek", false),
        ("peek_sealed", false),
        ("load", true),
        ("open", true),
    ] {
        let f = Fixture::with_auto_lock(Some(1)).await;
        let payload = json!({"value": SECRET});
        let sealed = f.put(&payload).await.unwrap();
        for turn in 0..2 {
            tokio::time::sleep(Duration::from_millis(600)).await;
            let read = match way {
                "peek" => f.slots.peek(&f.service, KIND).await.map(|r| r.unwrap().1),
                "peek_sealed" => f.slots.peek_sealed(&sealed),
                "load" => f.load().await.map(|r| r.unwrap().1),
                _ => f.slots.open(&sealed),
            };
            // By the second turn, a Vault that nothing kept awake is locked.
            if turn == 0 || stays_unlocked {
                assert_eq!(read.unwrap(), payload, "{way}");
            } else {
                assert!(matches!(read, Err(MastError::VaultLocked(_))), "{way}");
            }
        }
        assert_eq!(f.keyring.is_unlocked(&f.vault.id), stays_unlocked, "{way}");
    }
}

/// Between a rotation's commit and its key reaching the keyring, the Vault row names the
/// new version while the cached key is still the old one.
#[tokio::test]
async fn credentials_are_never_sealed_with_a_key_from_another_version() {
    let f = Fixture::new().await;
    f.store
        .rotate_vault_key_atomic(&f.vault.id, 2, &[], &[], &f.vault.owner_user_id, now_ms())
        .await
        .unwrap();
    let payload = json!({"value": "sealed"});
    let result = f.put(&payload).await;
    assert!(matches!(result, Err(MastError::Conflict(_))), "{result:?}");

    // A write that overlaps the publication waits for the matching key.
    let rotated = f.store.get_vault_by_id(&f.vault.id).await;
    let rotated = rotated.unwrap().unwrap();
    let publish = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        f.keyring.unlock(&rotated, Key256::generate());
    };
    let (stored, ()) = tokio::join!(f.put(&payload), publish);
    assert_eq!(stored.unwrap().key_version, 2);

    // A slow unlock holding the replaced key cannot take its place.
    let current = f.keyring.get(&rotated.id).unwrap();
    f.keyring.unlock(&f.vault, Key256::generate());
    let cached = f.keyring.get(&rotated.id).unwrap();
    assert_eq!(cached.as_bytes(), current.as_bytes());
    assert_eq!(cached.kek_version, 2);
}

#[tokio::test]
async fn credentials_entered_for_a_replaced_endpoint_are_not_stored() {
    let f = Fixture::new().await;
    let mut moved = f.service.clone();
    moved.upstream_url = Some("https://elsewhere.example.test/".into());
    f.store.update_service(&moved).await.unwrap();
    let payload = json!({"value": "for-the-old-endpoint"});
    let stale = f.put(&payload).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    let guard = f.slots.lock(&moved.id).await;
    f.slots
        .store(&guard, &moved, KIND, &payload, None, now_ms())
        .await
        .unwrap();
}
