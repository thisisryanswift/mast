//! Vault CRUD, Lock / Unlock / Panic Lock, and hybrid PQ Recovery Kit export.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_crypto::{PqRecoveryKeypair, seal_recovery_kit};
use mast_store::VaultRepo;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiJson, double_option, owned_vault};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::vault_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{self, NewVault, audit_user};

pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let mut vaults = Vec::new();
    for vault in state.store.list_vaults_for_user(&auth.user.id).await? {
        vaults.push(vault_dto(&state, &vault).await?);
    }
    Ok(Json(json!({ "vaults": vaults })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    slug: String,
    display_name: String,
    lock_policy: String,
    auto_lock_seconds: Option<i64>,
    master_password: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let lock_policy = VaultLockPolicy::parse(&body.lock_policy)
        .ok_or_else(|| ApiError::validation("lock_policy must be auto_unlock or ram_locked"))?;
    let password = body.master_password.map(SecretString::new);
    if lock_policy == VaultLockPolicy::AutoUnlock && password.is_some() {
        return Err(ApiError::validation(
            "master_password only applies to ram_locked vaults",
        ));
    }
    let vault = vault_keys::create_vault(
        &*state.store,
        &state.host_key,
        &state.keyring,
        NewVault {
            owner: &auth.user.id,
            slug: body.slug.trim(),
            display_name: &body.display_name,
            lock_policy,
            auto_lock_seconds: body.auto_lock_seconds,
            master_password: password.as_ref(),
        },
    )
    .await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.created",
        AuditDecision::Info,
        "vault created",
        Some(&vault.id),
        None,
        json!({ "slug": vault.slug, "lock_policy": vault.lock_policy.as_str() }),
    )
    .await?;
    let dto = vault_dto(&state, &vault).await?;
    Ok((StatusCode::CREATED, Json(json!({ "vault": dto }))).into_response())
}

#[derive(Deserialize)]
pub struct PatchBody {
    display_name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    auto_lock_seconds: Option<Option<i64>>,
}

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let mut vault = owned_vault(&state, &auth, &id).await?;
    if let Some(name) = body.display_name {
        if name.trim().is_empty() {
            return Err(ApiError::validation("display_name cannot be empty"));
        }
        vault.display_name = name.trim().to_owned();
    }
    if let Some(auto_lock) = body.auto_lock_seconds {
        if auto_lock.is_some_and(|s| s <= 0) {
            return Err(ApiError::validation("auto_lock_seconds must be positive"));
        }
        vault.auto_lock_seconds = auto_lock;
        // Re-arm the in-memory idle timer with the new setting.
        if let Ok(key) = state.keyring.get(&vault.id) {
            state
                .keyring
                .unlock(vault.id.clone(), key, vault.lock_policy, auto_lock);
        }
    }
    vault.updated_at = now_ms();
    state.store.update_vault(&vault).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.updated",
        AuditDecision::Info,
        "vault settings updated",
        Some(&vault.id),
        None,
        json!({ "auto_lock_seconds": vault.auto_lock_seconds }),
    )
    .await?;
    Ok(Json(json!({ "vault": vault_dto(&state, &vault).await? })))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = owned_vault(&state, &auth, &id).await?;
    state.keyring.lock(&vault.id);
    state.store.delete_vault(&vault.id).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.deleted",
        AuditDecision::Info,
        "vault deleted",
        Some(&vault.id),
        None,
        json!({ "slug": vault.slug }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn lock(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let vault = owned_vault(&state, &auth, &id).await?;
    state.keyring.lock(&vault.id);
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.locked",
        AuditDecision::Info,
        "vault locked by user",
        Some(&vault.id),
        None,
        json!({ "slug": vault.slug }),
    )
    .await?;
    Ok(Json(json!({ "vault": vault_dto(&state, &vault).await? })))
}

#[derive(Deserialize)]
pub struct UnlockBody {
    master_password: Option<String>,
}

pub async fn unlock(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UnlockBody>,
) -> ApiResult<Json<Value>> {
    let vault = owned_vault(&state, &auth, &id).await?;
    let key = match vault.lock_policy {
        VaultLockPolicy::AutoUnlock => {
            vault_keys::unwrap_with_host_key(&*state.store, &state.host_key, &vault).await?
        }
        VaultLockPolicy::RamLocked => {
            let password = body.master_password.map(SecretString::new).ok_or_else(|| {
                ApiError::validation("master_password is required to unlock a ram_locked vault")
            })?;
            match vault_keys::unwrap_with_password(&*state.store, &vault, &password).await {
                Ok(key) => key,
                Err(error) => {
                    audit_user(
                        &*state.store,
                        &auth.user.id,
                        "vault.unlock_failed",
                        AuditDecision::Deny,
                        "master password unlock failed",
                        Some(&vault.id),
                        None,
                        json!({ "slug": vault.slug }),
                    )
                    .await?;
                    return Err(match error {
                        MastError::Unauthorized(_) => {
                            ApiError::forbidden("Invalid master password")
                        }
                        other => other.into(),
                    });
                }
            }
        }
    };
    state.keyring.unlock(
        vault.id.clone(),
        key,
        vault.lock_policy,
        vault.auto_lock_seconds,
    );
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.unlocked",
        AuditDecision::Info,
        "vault unlocked by user",
        Some(&vault.id),
        None,
        json!({ "slug": vault.slug, "lock_policy": vault.lock_policy.as_str() }),
    )
    .await?;
    Ok(Json(json!({ "vault": vault_dto(&state, &vault).await? })))
}

/// Zeroizes every unlocked RAM-Locked Vault Key owned by the User and revokes active Leases on them.
pub async fn panic_lock(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    use mast_store::ApprovalRepo;

    let now = now_ms();
    let mut locked = Vec::new();
    for vault in state.store.list_vaults_for_user(&auth.user.id).await? {
        if vault.lock_policy == VaultLockPolicy::RamLocked {
            let _ = state.store.revoke_leases_for_vault(&vault.id, now).await?;
            if state.keyring.lock(&vault.id) {
                locked.push(vault.id.to_string());
            }
        }
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.panic_lock",
        AuditDecision::Info,
        "panic lock",
        None,
        None,
        json!({ "locked_vault_ids": locked }),
    )
    .await?;
    Ok(Json(json!({ "locked_vault_ids": locked })))
}

#[derive(Deserialize)]
pub struct RecoveryBody {
    recipient_public_key: Option<String>,
}

pub async fn recovery_kit(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RecoveryBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = owned_vault(&state, &auth, &id).await?;
    let vault_key = state.keyring.get(&vault.id)?;
    let kek_version = u32::try_from(vault.kek_version).map_err(|_| ApiError::internal())?;
    let (recipient, secret) = match body.recipient_public_key.filter(|k| !k.trim().is_empty()) {
        Some(public) => (public.trim().to_owned(), None),
        None => {
            let keypair = PqRecoveryKeypair::generate();
            (keypair.public_key.clone(), Some(keypair.secret_key))
        }
    };
    let armored = seal_recovery_kit(&vault.id, kek_version, &vault_key, &recipient)
        .map_err(|_| ApiError::validation("Invalid recipient public key"))?;
    let now = now_ms();
    state
        .store
        .add_vault_key_wrapper(&VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: vault.id.clone(),
            user_id: None,
            wrapper_kind: WrapperKind::PqRecovery,
            suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
            kek_version: vault.kek_version,
            kdf_params_json: Some(json!({ "recipient_public_key": recipient }).to_string()),
            wrapped_vk: armored.as_bytes().to_vec(),
            created_at: now,
        })
        .await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.recovery_kit_exported",
        AuditDecision::Info,
        "hybrid ML-KEM-768 + X25519 recovery kit exported",
        Some(&vault.id),
        None,
        json!({ "suite_id": CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1.as_str(), "generated_keypair": secret.is_some() }),
    )
    .await?;
    let mut response = json!({
        "suite_id": CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1.as_str(),
        "recipient_public_key": recipient,
        "armored_kit": armored,
        "created_at": now,
    });
    if let Some(secret) = secret {
        response["recovery_secret_key"] = secret.expose_secret().into();
    }
    Ok(Json(response))
}
