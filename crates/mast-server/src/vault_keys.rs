//! Vault Key lifecycle shared by the HTTP API and the `mast` CLI: creation with the
//! correct wrapper per Vault Lock Policy, host-sealed / master-password unwrapping,
//! and first-run admin bootstrap.

use mast_core::*;
use mast_crypto::{
    Argon2KdfParams, Key256, VaultKeyRing, hash_password, unwrap_vault_key_with_host_key,
    unwrap_vault_key_with_password, wrap_vault_key_with_host_key, wrap_vault_key_with_password,
};
use mast_store::Store;
use serde_json::{Value, json};

pub const DEFAULT_VAULT_SLUG: &str = "personal";
const MIN_PASSWORD_CHARS: usize = 8;

/// Lowercase URL-safe identifier: `[a-z0-9][a-z0-9-]{0,62}`.
pub fn validate_slug(kind: &str, slug: &str) -> MastResult<()> {
    let valid = !slug.is_empty()
        && slug.len() <= 63
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-');
    if !valid {
        return Err(MastError::Validation(format!(
            "{kind} must be 1-63 lowercase letters, digits, or dashes"
        )));
    }
    Ok(())
}

pub fn validate_password(password: &SecretString) -> MastResult<()> {
    if password.expose_secret().chars().count() < MIN_PASSWORD_CHARS {
        return Err(MastError::Validation(format!(
            "password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

fn kek_version(vault: &Vault) -> MastResult<u32> {
    u32::try_from(vault.kek_version).map_err(|_| MastError::Crypto("invalid kek_version".into()))
}

pub struct NewVault<'a> {
    pub owner: &'a UserId,
    pub slug: &'a str,
    pub display_name: &'a str,
    pub lock_policy: VaultLockPolicy,
    pub auto_lock_seconds: Option<i64>,
    pub master_password: Option<&'a SecretString>,
}

/// Creates a Vault with a fresh 256-bit Vault Key, wraps it per lock policy
/// (`auto_unlock` → host-sealed, `ram_locked` → Argon2id master password), and
/// unlocks it into the keyring.
pub async fn create_vault<S: Store + ?Sized>(
    store: &S,
    host_key: &Key256,
    keyring: &VaultKeyRing,
    input: NewVault<'_>,
) -> MastResult<Vault> {
    validate_slug("vault slug", input.slug)?;
    if input.slug == "u" {
        return Err(MastError::Validation(
            "vault slug 'u' is reserved for /mcp/u/{username}/... routes".into(),
        ));
    }
    if input.display_name.trim().is_empty() {
        return Err(MastError::Validation("display_name is required".into()));
    }
    if input.auto_lock_seconds.is_some_and(|s| s <= 0) {
        return Err(MastError::Validation(
            "auto_lock_seconds must be positive".into(),
        ));
    }
    let now = now_ms();
    let vault = Vault {
        id: VaultId::new(),
        owner_user_id: input.owner.clone(),
        slug: input.slug.to_owned(),
        display_name: input.display_name.trim().to_owned(),
        lock_policy: input.lock_policy,
        auto_lock_seconds: input.auto_lock_seconds,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: now,
        updated_at: now,
    };
    let vault_key = Key256::generate();
    let version = kek_version(&vault)?;
    let wrapper = match input.lock_policy {
        VaultLockPolicy::AutoUnlock => VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: vault.id.clone(),
            user_id: None,
            wrapper_kind: WrapperKind::HostSealed,
            suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
            kek_version: vault.kek_version,
            kdf_params_json: None,
            wrapped_vk: wrap_vault_key_with_host_key(host_key, &vault.id, version, &vault_key)?,
            created_at: now,
        },
        VaultLockPolicy::RamLocked => {
            let password = input.master_password.ok_or_else(|| {
                MastError::Validation("ram_locked vaults require master_password".into())
            })?;
            validate_password(password)?;
            let params = Argon2KdfParams::generate();
            VaultKeyWrapper {
                id: VaultKeyWrapperId::new(),
                vault_id: vault.id.clone(),
                user_id: None,
                wrapper_kind: WrapperKind::MasterPassword,
                suite_id: CryptoSuiteId::Argon2idXChaCha20Poly1305V1,
                kek_version: vault.kek_version,
                kdf_params_json: Some(
                    serde_json::to_string(&params)
                        .map_err(|_| MastError::Internal("kdf params".into()))?,
                ),
                wrapped_vk: wrap_vault_key_with_password(
                    password, &params, &vault.id, version, &vault_key,
                )?,
                created_at: now,
            }
        }
    };
    store.create_vault(&vault).await?;
    if let Err(error) = store.add_vault_key_wrapper(&wrapper).await {
        let _ = store.delete_vault(&vault.id).await;
        return Err(error);
    }
    keyring.unlock(
        vault.id.clone(),
        vault_key,
        vault.lock_policy,
        vault.auto_lock_seconds,
    );
    Ok(vault)
}

/// Unwraps the Vault Key from any host-sealed wrapper for the current `kek_version`.
pub async fn unwrap_with_host_key<S: Store + ?Sized>(
    store: &S,
    host_key: &Key256,
    vault: &Vault,
) -> MastResult<Key256> {
    let version = kek_version(vault)?;
    for wrapper in store.list_vault_key_wrappers(&vault.id).await? {
        if wrapper.wrapper_kind == WrapperKind::HostSealed
            && wrapper.kek_version == vault.kek_version
            && let Ok(key) =
                unwrap_vault_key_with_host_key(host_key, &vault.id, version, &wrapper.wrapped_vk)
        {
            return Ok(key);
        }
    }
    Err(MastError::VaultLocked(
        "no usable host-sealed wrapper for this vault".into(),
    ))
}

/// Unwraps the Vault Key with the master password. Wrong passwords yield `Unauthorized`.
pub async fn unwrap_with_password<S: Store + ?Sized>(
    store: &S,
    vault: &Vault,
    password: &SecretString,
) -> MastResult<Key256> {
    let mut saw_wrapper = false;
    for wrapper in store.list_vault_key_wrappers(&vault.id).await? {
        if wrapper.wrapper_kind != WrapperKind::MasterPassword {
            continue;
        }
        saw_wrapper = true;
        let Some(params) = wrapper
            .kdf_params_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Argon2KdfParams>(raw).ok())
        else {
            continue;
        };
        let Ok(version) = u32::try_from(wrapper.kek_version) else {
            continue;
        };
        if let Ok(key) = unwrap_vault_key_with_password(
            password,
            &params,
            &vault.id,
            version,
            &wrapper.wrapped_vk,
        ) {
            return Ok(key);
        }
    }
    if saw_wrapper {
        Err(MastError::Unauthorized("invalid master password".into()))
    } else {
        Err(MastError::Validation(
            "vault has no master password wrapper".into(),
        ))
    }
}

/// Appends a User-attributed Audit Event.
#[allow(clippy::too_many_arguments)]
pub async fn audit_user<S: Store + ?Sized>(
    store: &S,
    user_id: &UserId,
    event_type: &str,
    decision: AuditDecision,
    reason: &str,
    vault_id: Option<&VaultId>,
    service_id: Option<&ServiceId>,
    meta: Value,
) -> MastResult<AuditEvent> {
    store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now_ms(),
            event_type: event_type.into(),
            actor_kind: ActorKind::User,
            actor_id: Some(user_id.to_string()),
            owner_user_id: Some(user_id.clone()),
            vault_id: vault_id.cloned(),
            service_id: service_id.cloned(),
            credential_id: None,
            capability: None,
            decision,
            reason: reason.into(),
            sanitized_meta_json: meta.to_string(),
        })
        .await
}

pub struct AdminBootstrap<'a> {
    pub username: &'a str,
    pub display_name: &'a str,
    pub email: Option<&'a str>,
    pub password: &'a SecretString,
}

/// First-run setup: admin User + default `personal` auto-unlock Vault + audit trail.
/// Fails with `Conflict` once any User exists.
pub async fn bootstrap_admin<S: Store + ?Sized>(
    store: &S,
    host_key: &Key256,
    keyring: &VaultKeyRing,
    input: AdminBootstrap<'_>,
) -> MastResult<(User, Vault)> {
    if store.count_users().await? > 0 {
        return Err(MastError::Conflict("MAST is already initialized".into()));
    }
    validate_slug("username", input.username)?;
    validate_password(input.password)?;
    if input.display_name.trim().is_empty() {
        return Err(MastError::Validation("display_name is required".into()));
    }
    let now = now_ms();
    let user = User {
        id: UserId::new(),
        username: input.username.to_owned(),
        display_name: input.display_name.trim().to_owned(),
        email: input
            .email
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_owned),
        password_hash: Some(hash_password(input.password)?),
        role: UserRole::Admin,
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    let vault = Vault {
        id: VaultId::new(),
        owner_user_id: user.id.clone(),
        slug: DEFAULT_VAULT_SLUG.to_owned(),
        display_name: "Personal".to_owned(),
        lock_policy: VaultLockPolicy::AutoUnlock,
        auto_lock_seconds: None,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: now,
        updated_at: now,
    };
    let vault_key = Key256::generate();
    let wrapped_vk = wrap_vault_key_with_host_key(host_key, &vault.id, 1, &vault_key)?;
    let wrapper = VaultKeyWrapper {
        id: VaultKeyWrapperId::new(),
        vault_id: vault.id.clone(),
        user_id: None,
        wrapper_kind: WrapperKind::HostSealed,
        suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
        kek_version: 1,
        kdf_params_json: None,
        wrapped_vk,
        created_at: now,
    };
    store
        .bootstrap_initial_admin(&user, &vault, &wrapper)
        .await?;
    keyring.unlock(
        vault.id.clone(),
        vault_key,
        vault.lock_policy,
        vault.auto_lock_seconds,
    );
    audit_user(
        store,
        &user.id,
        "auth.setup",
        AuditDecision::Info,
        "initial admin user created",
        Some(&vault.id),
        None,
        json!({ "username": user.username, "default_vault": vault.slug }),
    )
    .await?;
    Ok((user, vault))
}
