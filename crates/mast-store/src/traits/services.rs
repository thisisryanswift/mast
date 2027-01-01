//! Services and their Credentials.

use async_trait::async_trait;
use mast_core::*;

use super::EventFor;

/// How an atomic Service update treats existing Credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialInvalidation {
    None,
    /// Delete access/refresh tokens and static secrets, keeping any static `oauth21_client`.
    TokensOnly,
    /// Delete every Credential on the Service (including any `oauth21_client`).
    All,
}

/// Input for [`ServiceRepo::apply_service_patch`]: updates the Service row and applies
/// credential invalidation, optional OAuth client replacement, pending OAuth flow cleanup,
/// approval/lease expiry, and the Audit Event inside one `BEGIN IMMEDIATE` transaction.
///
/// What was checked before may be out of date by then, so the transaction checks it again.
#[derive(Clone, Debug)]
pub struct ServicePatch {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// Only an Admin may make this change: it sets private or loopback egress, or moves the
    /// endpoints of a Service that has it.
    pub requires_admin: bool,
    /// [`mast_core::service_revision`] of the Service the change was reviewed against.
    pub expected_service_revision: Option<String>,
    pub service: Service,
    pub invalidation: CredentialInvalidation,
    pub clear_oauth_flows: bool,
    pub expire_approvals_and_leases: bool,
    pub clear_discovered_tools: bool,
    pub replacement_credential: Option<Credential>,
    pub audit_event: NewAuditEvent,
}

/// A Service and what is bound to it, all at one moment.
#[derive(Clone, Debug)]
pub struct ServiceEditSnapshot {
    pub service: Service,
    /// The static `oauth21_client`, still sealed.
    pub oauth_client: Option<Credential>,
    /// The kinds of the stored Credentials, each once, sorted by name.
    pub credential_kinds: Vec<CredentialKind>,
    pub pending_oauth_flows: i64,
    /// Neither decided nor past their expiry.
    pub pending_approvals: i64,
    /// Neither revoked, expired nor used up.
    pub active_leases: i64,
}

/// Input for [`ServiceRepo::create_service_with_credentials`].
#[derive(Clone, Debug)]
pub struct NewService {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// Only an Admin may create it: it has private or loopback egress.
    pub requires_admin: bool,
    /// Complete, including what `config_json` says about the Credentials.
    pub service: Service,
    /// Sealed for `service`, at most one of each kind.
    pub credentials: Vec<Credential>,
}

/// Input for [`ServiceRepo::rotate_credentials`].
#[derive(Clone, Debug)]
pub struct CredentialRotation {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// [`mast_core::service_revision`] of the Service the rotation was prepared for.
    pub expected_service_revision: Option<String>,
    /// The Service as it was when the request was checked and `credentials` were sealed.
    pub service: Service,
    /// Replaces the `config_json` of the Service. `None` leaves the row as it is.
    pub config_json: Option<String>,
    /// Sealed for `service`. Each fills or replaces the slot of its kind.
    pub credentials: Vec<Credential>,
    pub now_ms: i64,
}

#[async_trait]
pub trait ServiceRepo: Send + Sync {
    /// Only the row, without an Audit Event. Users create Services through
    /// [`Self::create_service_with_credentials`].
    async fn create_service(&self, service: &Service) -> MastResult<()>;
    /// Stores a Service, its first Credentials and the `service.created` Audit Event in one
    /// `BEGIN IMMEDIATE` transaction. `Forbidden` if the actor lost the authority to do so, and
    /// `Conflict` if the slug is taken or the Vault Key was rotated. Nothing is left on error.
    async fn create_service_with_credentials(&self, new: NewService) -> MastResult<()>;
    /// Replaces Credentials of a Service, and the settings that go with them, together with the
    /// `credential.rotated` Audit Event in one `BEGIN IMMEDIATE` transaction. Returns the
    /// Service as stored. `Forbidden` if the actor lost the authority to do so, and `Conflict`
    /// if the Service is not the expected one anymore. Nothing changes on error.
    async fn rotate_credentials(&self, rotation: CredentialRotation) -> MastResult<Service>;
    async fn get_service_by_id(&self, id: &ServiceId) -> MastResult<Option<Service>>;
    /// Same as [`Self::get_service_by_id`], omitting `discovered_tools_json` for hot paths
    /// (such as per-message SSE access checks) that do not inspect the cached tool catalog.
    async fn get_service_by_id_without_catalog(
        &self,
        id: &ServiceId,
    ) -> MastResult<Option<Service>>;
    async fn get_service_by_vault_slug(
        &self,
        vault_id: &VaultId,
        slug: &str,
    ) -> MastResult<Option<Service>>;
    async fn list_services_for_vault(&self, vault_id: &VaultId) -> MastResult<Vec<Service>>;
    async fn count_services_for_vault(&self, vault_id: &VaultId) -> MastResult<i64>;
    /// Updates mutable configuration fields. `vault_id`, `created_at`, and the
    /// discovered-tools cache are not changed (see `update_service_discovered_tools`).
    /// Replaces the Service row. Changing `upstream_url` also expires the Service's pending
    /// Approval Requests and revokes its Leases, in the same transaction.
    async fn update_service(&self, service: &Service) -> MastResult<()>;
    /// Atomically applies a Service patch together with credential invalidation/replacement,
    /// pending OAuth flow cleanup, discovered-tool reset, approval/lease revocation, and its
    /// Audit Event.
    /// `Forbidden` if the actor lost the authority to make it, and `Conflict` if the Service is
    /// no longer the one expected. Nothing changes on error.
    async fn apply_service_patch(&self, patch: ServicePatch) -> MastResult<()>;
    /// Read-only: a Service with everything [`Self::apply_service_patch`] can take away from it.
    /// One read transaction, so a concurrent edit is either in all of it or in none.
    async fn service_edit_snapshot(
        &self,
        id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<ServiceEditSnapshot>>;
    /// Stores a catalog fetched from `synced`, the Service as it was when the sync began.
    /// `Conflict` if its configuration changed meanwhile, when the tools may be another
    /// endpoint's, or if another sync finished meanwhile, when they may be older.
    async fn update_service_discovered_tools(
        &self,
        synced: &Service,
        discovered_tools_json: Option<&str>,
        synced_at: i64,
    ) -> MastResult<()>;
    /// [`Self::update_service_discovered_tools`] for a sync that `actor` asked for, with its
    /// Audit Event in the same transaction. `Forbidden` if they may not edit the Service anymore.
    async fn update_service_discovered_tools_with_audit(
        &self,
        synced: &Service,
        discovered_tools_json: Option<&str>,
        synced_at: i64,
        actor: &UserId,
        audit_event: NewAuditEvent,
    ) -> MastResult<()>;
    /// Only the row, without an Audit Event. Users delete Services through
    /// [`Self::delete_service_with_audit`].
    async fn delete_service(&self, id: &ServiceId) -> MastResult<bool>;
    /// Deletes the Service and appends `service.deleted`. Audits nothing if there is no such
    /// Service. `Forbidden` if the actor may not edit it.
    async fn delete_service_with_audit(
        &self,
        id: &ServiceId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
}

#[async_trait]
pub trait CredentialRepo: Send + Sync {
    /// Inserts or replaces the single Credential for `(service_id, credential_kind)`.
    ///
    /// On replace, the original `id` and `created_at` are kept. `vault_id` must match the
    /// Service's Vault (`Validation` otherwise). Returns the stored row.
    ///
    /// `upstream_url` is the endpoint this Credential was obtained for. Fails with
    /// `Conflict` if the Service has moved since, or if the Vault Key was rotated.
    async fn upsert_credential(
        &self,
        credential: &Credential,
        upstream_url: Option<&str>,
    ) -> MastResult<Credential>;
    /// [`Self::upsert_credential`] for one that `actor` obtained, with the Audit Event about the
    /// Credential as stored in the same transaction. `Forbidden` if they may not edit the Service
    /// anymore.
    async fn upsert_credential_with_audit(
        &self,
        credential: &Credential,
        upstream_url: Option<&str>,
        actor: &UserId,
        audit_event: &EventFor<'_, Credential>,
    ) -> MastResult<Credential>;
    /// The Credential for `service`. Fails with `Conflict` if the stored Service no longer
    /// has `service.upstream_url`, so a caller holding an outdated row can never send the
    /// Credential for a new endpoint to the previous one.
    async fn get_credential_for_service(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<Credential>>;
    async fn list_credentials_for_service(
        &self,
        service_id: &ServiceId,
    ) -> MastResult<Vec<Credential>>;
    async fn delete_credentials_for_service(&self, service_id: &ServiceId) -> MastResult<u64>;
}
