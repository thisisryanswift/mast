//! Bundles.

use async_trait::async_trait;
use mast_core::*;

#[async_trait]
pub trait BundleRepo: Send + Sync {
    /// The Bundle with its Services, without an Audit Event. Users create Bundles through
    /// [`Self::create_bundle_with_audit`].
    async fn create_bundle(&self, bundle: &Bundle, services: &[BundleService]) -> MastResult<()>;
    /// [`Self::create_bundle`], which also appends `bundle.created` in the same transaction.
    /// `NotFound` if the owner is not a member of the Vault of each Service.
    async fn create_bundle_with_audit(
        &self,
        bundle: &Bundle,
        services: &[BundleService],
    ) -> MastResult<()>;
    async fn get_bundle_by_id(&self, id: &BundleId) -> MastResult<Option<Bundle>>;
    async fn get_bundle_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Bundle>>;
    /// Returns the Bundle if `slug` is globally unique across users, `None` if absent,
    /// or `MastError::Conflict` if multiple users share `slug`.
    async fn get_bundle_by_slug(&self, slug: &str) -> MastResult<Option<Bundle>>;
    async fn list_bundles_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Bundle>>;
    /// Updates the Bundle, replaces its Services if any are given, and appends `bundle.updated`.
    /// Checks the owner like [`Self::create_bundle_with_audit`].
    async fn update_bundle(
        &self,
        bundle: &Bundle,
        services: Option<&[BundleService]>,
    ) -> MastResult<()>;
    /// Deletes the Bundle and appends `bundle.deleted`. Audits nothing if there is no such Bundle.
    async fn delete_bundle(&self, id: &BundleId, now_ms: i64) -> MastResult<bool>;
    async fn list_bundle_services(&self, bundle_id: &BundleId) -> MastResult<Vec<BundleService>>;
}
