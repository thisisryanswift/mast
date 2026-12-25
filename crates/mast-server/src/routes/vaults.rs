//! Vault CRUD, Lock / Unlock / Panic Lock, and hybrid PQ Recovery Kit export.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_crypto::{
    EnvelopeAad, Key256, PqRecoveryKeypair, SealedRecord, decrypt_record, encrypt_record,
    seal_recovery_kit, wrap_vault_key_with_host_key,
};
use mast_store::{
    CredentialRepo, ReencryptedCredential, ServiceRepo, UserPqKeyRepo, UserRepo, VaultMemberRepo,
    VaultRepo,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ApiJson, double_option, require_vault_editor, require_vault_member, require_vault_owner,
};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{vault_dto, vault_member_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{self, NewVault, audit_user};

pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let mut vaults = Vec::new();
    for (vault, _) in state.store.list_vaults_for_member(&auth.user.id).await? {
        vaults.push(vault_dto(&state, &vault, &auth.user.id).await?);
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
    unmatched_host_policy: Option<String>,
}

fn parse_unmatched(raw: &str) -> ApiResult<UnmatchedHostPolicy> {
    UnmatchedHostPolicy::parse(raw)
        .ok_or_else(|| ApiError::validation("unmatched_host_policy must be deny or passthrough"))
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let lock_policy = VaultLockPolicy::parse(&body.lock_policy)
        .ok_or_else(|| ApiError::validation("lock_policy must be auto_unlock or ram_locked"))?;
    let password = body
        .master_password
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
    if lock_policy == VaultLockPolicy::AutoUnlock && password.is_some() {
        return Err(ApiError::validation(
            "master_password only applies to ram_locked vaults",
        ));
    }
    let unmatched_host_policy = body
        .unmatched_host_policy
        .as_deref()
        .map(parse_unmatched)
        .transpose()?
        .unwrap_or_default();
    // `ram_locked` Vaults are also PQ-wrapped to the creator's own keypair, so the
    // creator (and later members) unlock with their account password (ADR-0006).
    let pq_key = match lock_policy {
        VaultLockPolicy::RamLocked => state.store.get_user_pq_key(&auth.user.id).await?,
        VaultLockPolicy::AutoUnlock => None,
    };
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
            unmatched_host_policy,
            creator_pq_public_key: pq_key.as_ref().map(|k| k.public_key.as_str()),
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
        json!({
            "slug": vault.slug,
            "lock_policy": vault.lock_policy.as_str(),
            "unmatched_host_policy": vault.unmatched_host_policy.as_str(),
            "member_pq_wrapped": pq_key.is_some(),
        }),
    )
    .await?;
    let dto = vault_dto(&state, &vault, &auth.user.id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "vault": dto }))).into_response())
}

#[derive(Deserialize)]
pub struct PatchBody {
    display_name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    auto_lock_seconds: Option<Option<i64>>,
    unmatched_host_policy: Option<String>,
}

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    // A rotation republishes the settings it read together with the new Vault Key.
    let _key_guard = state.vault_key_lock.lock().await;
    let mut vault = require_vault_owner(&state, &auth, &id).await?;
    if let Some(raw) = body.unmatched_host_policy.as_deref() {
        vault.unmatched_host_policy = parse_unmatched(raw)?;
    }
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
        state.keyring.set_auto_lock(&vault.id, auto_lock);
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
        json!({
            "auto_lock_seconds": vault.auto_lock_seconds,
            "unmatched_host_policy": vault.unmatched_host_policy.as_str(),
        }),
    )
    .await?;
    Ok(Json(
        json!({ "vault": vault_dto(&state, &vault, &auth.user.id).await? }),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = require_vault_owner(&state, &auth, &id).await?;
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
    let vault = require_vault_editor(&state, &auth, &id).await?;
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
    Ok(Json(
        json!({ "vault": vault_dto(&state, &vault, &auth.user.id).await? }),
    ))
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
    let (vault, _) = require_vault_member(&state, &auth, &id).await?;
    let key = match vault.lock_policy {
        VaultLockPolicy::AutoUnlock => {
            vault_keys::unwrap_with_host_key(&*state.store, &state.host_key, &vault).await?
        }
        VaultLockPolicy::RamLocked => {
            let password = body
                .master_password
                .filter(|p| !p.is_empty())
                .map(SecretString::new)
                .ok_or_else(|| {
                    ApiError::validation(
                        "master_password (your account password or the vault master password) is required to unlock a ram_locked vault",
                    )
                })?;
            match unlock_ram_locked(&state, &vault, &auth.user.id, &password).await {
                Ok(key) => key,
                Err(error) => {
                    audit_user(
                        &*state.store,
                        &auth.user.id,
                        "vault.unlock_failed",
                        AuditDecision::Deny,
                        "vault unlock failed",
                        Some(&vault.id),
                        None,
                        json!({ "slug": vault.slug }),
                    )
                    .await?;
                    return Err(error);
                }
            }
        }
    };
    // Argon2id takes a while: never publish a key that a rotation replaced meanwhile.
    let _key_guard = state.vault_key_lock.lock().await;
    let unwrapped_version = vault.kek_version;
    let (vault, _) = require_vault_member(&state, &auth, &id).await?;
    if vault.kek_version != unwrapped_version {
        return Err(ApiError::conflict(
            "Vault key was rotated during unlock; try again",
        ));
    }
    state.keyring.unlock(&vault, key);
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
    Ok(Json(
        json!({ "vault": vault_dto(&state, &vault, &auth.user.id).await? }),
    ))
}

/// Unlocks a `ram_locked` Vault for `user_id`: first via their own `user_pq_wrapped`
/// wrapper (account password unseals their ML-KEM-768 + X25519 secret key), then
/// the legacy Vault master password wrapper. Argon2id runs on a blocking thread.
pub(crate) async fn unlock_ram_locked(
    state: &AppState,
    vault: &Vault,
    user_id: &UserId,
    password: &SecretString,
) -> ApiResult<Key256> {
    let pq_wrapper = vault_keys::member_pq_wrapper(&*state.store, vault, user_id).await?;
    let pq_key = match &pq_wrapper {
        Some(_) => state.store.get_user_pq_key(user_id).await?,
        None => None,
    };
    let _permit = state
        .kdf_semaphore
        .acquire()
        .await
        .map_err(|_| ApiError::internal())?;
    if let (Some(wrapper), Some(pq_key)) = (pq_wrapper.as_ref(), pq_key) {
        let (vault, user_id, wrapped, password) = (
            vault.clone(),
            user_id.clone(),
            wrapper.wrapped_vk.clone(),
            password.clone(),
        );
        let unwrapped = tokio::task::spawn_blocking(move || {
            vault_keys::unwrap_with_user_pq_key(&vault, &user_id, &pq_key, &wrapped, &password)
        })
        .await
        .map_err(|_| ApiError::internal())?;
        if let Ok(key) = unwrapped {
            return Ok(key);
        }
    }
    let wrappers = state.store.list_vault_key_wrappers(&vault.id).await?;
    if !wrappers
        .iter()
        .any(|w| w.wrapper_kind == WrapperKind::MasterPassword)
    {
        return Err(if pq_wrapper.is_some() {
            ApiError::forbidden("Invalid password")
        } else {
            ApiError::forbidden(
                "You have no key wrapper for this vault; ask a vault owner to re-add you",
            )
        });
    }
    let (vault, password) = (vault.clone(), password.clone());
    tokio::task::spawn_blocking(move || {
        vault_keys::unwrap_master_password_wrappers(&vault, &wrappers, &password)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|error| match error {
        MastError::Unauthorized(_) => ApiError::forbidden("Invalid password"),
        other => other.into(),
    })
}

/// Zeroizes every unlocked RAM-Locked Vault Key owned by the User and revokes active Leases on them.
pub async fn panic_lock(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    use mast_store::ApprovalRepo;

    let now = now_ms();
    let mut locked = Vec::new();
    for (vault, role) in state.store.list_vaults_for_member(&auth.user.id).await? {
        // Panic Lock covers every RAM-Locked Vault the User may lock (`owner`/`editor`).
        if vault.lock_policy == VaultLockPolicy::RamLocked && role.can_edit_services() {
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
    let vault = require_vault_owner(&state, &auth, &id).await?;
    let vault_key = state.keyring.get_version(&vault.id, vault.kek_version)?;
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

async fn members_response(state: &AppState, vault: &Vault) -> ApiResult<Vec<Value>> {
    let wrappers = state.store.list_vault_key_wrappers(&vault.id).await?;
    let mut members = Vec::new();
    for member in state.store.list_vault_members(&vault.id).await? {
        members.push(vault_member_dto(&*state.store, &member, &wrappers, vault.kek_version).await?);
    }
    Ok(members)
}

async fn member_dto_for(state: &AppState, vault: &Vault, user_id: &UserId) -> ApiResult<Value> {
    let member = state
        .store
        .get_vault_member(&vault.id, user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Vault member not found"))?;
    let wrappers = state.store.list_vault_key_wrappers(&vault.id).await?;
    vault_member_dto(&*state.store, &member, &wrappers, vault.kek_version).await
}

fn parse_role(raw: &str) -> ApiResult<VaultMemberRole> {
    VaultMemberRole::parse(raw)
        .ok_or_else(|| ApiError::validation("role must be owner, editor, or member"))
}

/// `GET /api/v1/vaults/{id}/members` (any member).
pub async fn list_members(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, _) = require_vault_member(&state, &auth, &id).await?;
    Ok(Json(
        json!({ "members": members_response(&state, &vault).await? }),
    ))
}

#[derive(Deserialize)]
pub struct AddMemberBody {
    user_id: String,
    role: String,
}

/// `POST /api/v1/vaults/{id}/members` (`owner` + step-up). For `ram_locked` Vaults
/// the current Vault Key is PQ-wrapped to the new member's hybrid public key.
pub async fn add_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<AddMemberBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let _key_guard = state.vault_key_lock.lock().await;
    let vault = require_vault_owner(&state, &auth, &id).await?;
    let role = parse_role(&body.role)?;
    let target = state
        .store
        .get_user_by_id(&UserId::from(body.user_id.trim()))
        .await?
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    if state
        .store
        .get_vault_member(&vault.id, &target.id)
        .await?
        .is_some()
    {
        return Err(ApiError::conflict(
            "User is already a member of this Vault; use PATCH to change their role",
        ));
    }
    let now = now_ms();
    let mut pq_wrapped = false;
    if vault.lock_policy == VaultLockPolicy::RamLocked {
        let vault_key = state
            .keyring
            .get_version(&vault.id, vault.kek_version)
            .map_err(|_| ApiError::vault_locked("Unlock the vault before adding members"))?;
        let pq_key = state
            .store
            .get_user_pq_key(&target.id)
            .await?
            .ok_or_else(|| {
                ApiError::validation(
                    "User has not initialized their post-quantum key yet (they must sign in with a password once)",
                )
            })?;
        let wrapper =
            vault_keys::user_pq_wrapper(&vault, &target.id, &vault_key, &pq_key.public_key, now)?;
        state
            .store
            .delete_vault_key_wrapper_for_user(&vault.id, &target.id)
            .await?;
        state.store.add_vault_key_wrapper(&wrapper).await?;
        pq_wrapped = true;
    }
    let member = VaultMember {
        vault_id: vault.id.clone(),
        user_id: target.id.clone(),
        role,
        added_by_user_id: Some(auth.user.id.clone()),
        created_at: now,
        updated_at: now,
    };
    if let Err(error) = state.store.upsert_vault_member(&member).await {
        if pq_wrapped {
            let _ = state
                .store
                .delete_vault_key_wrapper_for_user(&vault.id, &target.id)
                .await;
        }
        return Err(error.into());
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.member_added",
        AuditDecision::Info,
        "vault member added",
        Some(&vault.id),
        None,
        json!({ "user_id": target.id, "role": role.as_str(), "pq_wrapped": pq_wrapped }),
    )
    .await?;
    let dto = member_dto_for(&state, &vault, &target.id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "member": dto }))).into_response())
}

#[derive(Deserialize)]
pub struct PatchMemberBody {
    role: String,
}

/// `PATCH /api/v1/vaults/{id}/members/{user_id}` (`owner` + step-up).
pub async fn patch_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((id, user_id)): Path<(String, String)>,
    ApiJson(body): ApiJson<PatchMemberBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = require_vault_owner(&state, &auth, &id).await?;
    let role = parse_role(&body.role)?;
    let mut member = state
        .store
        .get_vault_member(&vault.id, &UserId::from(user_id.as_str()))
        .await?
        .ok_or_else(|| ApiError::not_found("Vault member not found"))?;
    let previous = member.role;
    member.role = role;
    member.updated_at = now_ms();
    // The store refuses demoting the last owner with `409 conflict`.
    state.store.upsert_vault_member(&member).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.member_updated",
        AuditDecision::Info,
        "vault member role changed",
        Some(&vault.id),
        None,
        json!({ "user_id": member.user_id, "from": previous.as_str(), "role": role.as_str() }),
    )
    .await?;
    Ok(Json(
        json!({ "member": member_dto_for(&state, &vault, &member.user_id).await? }),
    ))
}

/// `DELETE /api/v1/vaults/{id}/members/{user_id}` (`owner` + step-up). Also removes
/// the member's `user_pq_wrapped` wrapper; rotate the key to revoke cached copies.
pub async fn remove_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let _key_guard = state.vault_key_lock.lock().await;
    let vault = require_vault_owner(&state, &auth, &id).await?;
    let user_id = UserId::from(user_id.as_str());
    // The store refuses removing the last owner with `409 conflict`.
    if !state.store.remove_vault_member(&vault.id, &user_id).await? {
        return Err(ApiError::not_found("Vault member not found"));
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.member_removed",
        AuditDecision::Info,
        "vault member removed",
        Some(&vault.id),
        None,
        json!({ "user_id": user_id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/vaults/{id}/rotate-key` (`owner` + step-up + unlocked Vault).
///
/// Generates a fresh 256-bit Vault Key, re-encrypts every Credential, and re-wraps it
/// (host key for `auto_unlock`; every current member's PQ key for `ram_locked`) in one
/// atomic store transaction. Legacy master-password wrappers and Recovery Kits are
/// bound to the old `kek_version` and stop working; export a new Recovery Kit.
pub async fn rotate_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let _key_guard = state.vault_key_lock.lock().await;
    let vault = require_vault_owner(&state, &auth, &id).await?;
    let old_vk = state
        .keyring
        .get_version(&vault.id, vault.kek_version)
        .map_err(|_| ApiError::vault_locked("Unlock the vault before rotating its key"))?;
    let new_vk = Key256::generate();
    let new_kek_version = vault.kek_version + 1;
    let new_version = u32::try_from(new_kek_version).map_err(|_| ApiError::internal())?;
    let now = now_ms();
    let mut rotated = vault.clone();
    rotated.kek_version = new_kek_version;

    // Re-encrypt every Credential under the new Vault Key.
    let mut reencrypted = Vec::new();
    for service in state.store.list_services_for_vault(&vault.id).await? {
        for credential in state
            .store
            .list_credentials_for_service(&service.id)
            .await?
        {
            reencrypted.push(ReencryptedCredential {
                previous_ciphertext: credential.ciphertext.clone(),
                credential: reencrypt_credential(
                    &old_vk,
                    &new_vk,
                    credential,
                    new_kek_version,
                    now,
                )?,
            });
        }
    }

    let mut wrappers = Vec::new();
    match vault.lock_policy {
        VaultLockPolicy::AutoUnlock => wrappers.push(VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: vault.id.clone(),
            user_id: None,
            wrapper_kind: WrapperKind::HostSealed,
            suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
            kek_version: new_kek_version,
            kdf_params_json: None,
            wrapped_vk: wrap_vault_key_with_host_key(
                &state.host_key,
                &vault.id,
                new_version,
                &new_vk,
            )?,
            created_at: now,
        }),
        VaultLockPolicy::RamLocked => {
            for member in state.store.list_vault_members(&vault.id).await? {
                if let Some(pq_key) = state.store.get_user_pq_key(&member.user_id).await? {
                    wrappers.push(vault_keys::user_pq_wrapper(
                        &rotated,
                        &member.user_id,
                        &new_vk,
                        &pq_key.public_key,
                        now,
                    )?);
                }
            }
            // Never leave a RAM-Locked Vault without any way to unlock it.
            if wrappers.is_empty() {
                return Err(ApiError::validation(
                    "No vault member has a post-quantum key; rotation would make the vault unrecoverable",
                ));
            }
        }
    }
    state
        .store
        .rotate_vault_key_atomic(&vault.id, new_kek_version, &wrappers, &reencrypted, now)
        .await?;
    state.keyring.unlock(&rotated, new_vk);
    let vault = state
        .store
        .get_vault_by_id(&vault.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Vault not found"))?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "vault.key_rotated",
        AuditDecision::Info,
        "vault key rotated",
        Some(&vault.id),
        None,
        json!({
            "kek_version": new_kek_version,
            "reencrypted_credentials": reencrypted.len(),
            "wrapper_count": wrappers.len(),
        }),
    )
    .await?;
    Ok(Json(json!({
        "vault": vault_dto(&state, &vault, &auth.user.id).await?,
        "kek_version": new_kek_version,
        "reencrypted_credentials": reencrypted.len(),
    })))
}

fn reencrypt_credential(
    old_vk: &Key256,
    new_vk: &Key256,
    mut credential: Credential,
    new_kek_version: i64,
    now: i64,
) -> ApiResult<Credential> {
    let sealed = SealedRecord {
        wrapped_dek: std::mem::take(&mut credential.wrapped_dek),
        ciphertext: std::mem::take(&mut credential.ciphertext),
    };
    let plaintext = decrypt_record(old_vk, &credential_aad(&credential)?, &sealed)?;
    credential.key_version = new_kek_version;
    let resealed = encrypt_record(
        new_vk,
        &credential_aad(&credential)?,
        plaintext.expose_secret(),
    )?;
    credential.wrapped_dek = resealed.wrapped_dek;
    credential.ciphertext = resealed.ciphertext;
    credential.updated_at = now;
    Ok(credential)
}

/// Same stable slot AAD as `mast_mcp::credential_envelope_aad` / the brokers.
fn credential_aad(credential: &Credential) -> ApiResult<EnvelopeAad<'_>> {
    Ok(mast_mcp::credential_envelope_aad(credential)?)
}
