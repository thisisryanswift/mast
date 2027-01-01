//! Editing a Service: whether an edit is allowed, what it changes, and what it costs.
//!
//! [`plan`] is the only place that decides this. `PATCH /services/:id` carries its plan out
//! with [`EditPlan::save`], and `POST /services/:id/edit-preview` describes it with
//! [`EditPlan::impact`], so a client never has to work out the cost of an edit by itself.

use mast_access::credential::CredentialGuard;
use mast_core::*;
use mast_mcp::{OAuth21ClientSecretPayload, enrollment_allowed_hosts, service_egress_policy};
use mast_store::{CredentialInvalidation, ServiceEditSnapshot, ServicePatch, ServiceRepo};
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::routes::JsonObject;
use crate::routes::services::oauth_client_fingerprint;
use crate::service_config::{
    self, ProxyConfigBody, parse_upstream_url, reaches_loopback, require_egress_admin,
    require_loopback_admin,
};
use crate::state::AppState;
use crate::static_oauth_client::{CheckedClient, OAuthClientBody};

/// An edit as requested: a JSON object of [`EditFields`].
#[derive(Deserialize)]
#[serde(from = "JsonObject<EditFields>")]
pub struct EditBody(EditFields);

impl From<JsonObject<EditFields>> for EditBody {
    fn from(JsonObject(fields): JsonObject<EditFields>) -> Self {
        Self(fields)
    }
}

/// Fields left out keep their value. None can be `null`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditFields {
    #[serde(default, deserialize_with = "non_null")]
    display_name: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    upstream_url: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    mcp_transport: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    audit_redaction_mode: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "non_null")]
    proxy_config: Option<ProxyConfigBody>,
    #[serde(default, deserialize_with = "non_null")]
    oauth_client: Option<OAuthClientBody>,
    /// [`service_revision`] the edit was reviewed against.
    #[serde(default, deserialize_with = "non_null")]
    expected_service_revision: Option<String>,
}

/// A field that was sent, where `null` is not the same as leaving it out.
fn non_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl EditBody {
    /// Refuses what only a preview may contain, and a body without any field. One that only
    /// names the revision changes nothing, unless the Service did.
    pub fn require_savable(&self) -> ApiResult<()> {
        let EditFields {
            display_name,
            upstream_url,
            mcp_transport,
            audit_redaction_mode,
            enabled,
            proxy_config,
            oauth_client,
            expected_service_revision,
        } = &self.0;
        if display_name.is_none()
            && upstream_url.is_none()
            && mcp_transport.is_none()
            && audit_redaction_mode.is_none()
            && enabled.is_none()
            && proxy_config.is_none()
            && oauth_client.is_none()
            && expected_service_revision.is_none()
        {
            return Err(ApiError::validation("provide at least one field to update"));
        }
        match oauth_client {
            Some(client) => client.require_savable(),
            None => Ok(()),
        }
    }
}

/// An allowed edit that has not been saved.
pub struct EditPlan {
    before: ServiceEditSnapshot,
    after: Service,
    oauth_client: Option<CheckedClient>,
    proxy_config_updated: bool,
    /// Saving has to find the User still an Admin.
    requires_admin: bool,
    expected_service_revision: Option<String>,
    effects: Effects,
}

/// What saving does besides updating the Service, whether or not there is anything to lose.
#[derive(Clone, Copy)]
struct Effects {
    /// The Service can reach a host it could not reach before.
    hosts_widened: bool,
    invalidation: CredentialInvalidation,
    /// OAuth enrollments under way could not be completed anymore.
    ends_enrollments: bool,
    /// Approvers decided on calls to the hosts the Service had until now.
    ends_approvals: bool,
}

impl Effects {
    fn of(before: &Service, after: &Service, replaces_oauth_client: bool) -> Self {
        let moved = before.upstream_url != after.upstream_url;
        let hosts_widened = service_config::reaches_new_host(before, after);
        // Tokens and static secrets bound to the old targets must not reach new ones. A static
        // OAuth client registration survives unless the upstream URL changed.
        let invalidation = if moved {
            CredentialInvalidation::All
        } else if hosts_widened || replaces_oauth_client {
            CredentialInvalidation::TokensOnly
        } else {
            CredentialInvalidation::None
        };
        Self {
            hosts_widened,
            invalidation,
            // An enrollment is bound to the list of hosts itself, so narrowing it is enough.
            ends_enrollments: invalidation != CredentialInvalidation::None
                || enrollment_allowed_hosts(before) != enrollment_allowed_hosts(after),
            ends_approvals: moved || hosts_widened,
        }
    }

    /// The tool catalog belongs to the previous binding.
    fn resets_binding(self) -> bool {
        self.invalidation != CredentialInvalidation::None
    }
}

/// What an edit would cost if it were saved now. Never says anything about a secret but
/// whether one is lost.
#[derive(Serialize)]
pub struct EditImpact {
    /// Of the Service as it is, to send as `expected_service_revision` when saving.
    service_revision: String,
    hosts_widened: bool,
    /// At least one stored Credential would be deleted, and not replaced.
    credentials_invalidated: bool,
    /// The kinds of those Credentials, sorted by name.
    invalidated_credential_kinds: Vec<CredentialKind>,
    /// The static OAuth client is among them.
    oauth_client_cleared: bool,
    /// The static OAuth client would be replaced by one without a secret, and it has one.
    oauth_client_secret_cleared: bool,
    oauth_flows_cleared: bool,
    discovered_tools_cleared: bool,
    active_leases_revoked: i64,
    pending_approvals_expired: i64,
}

/// The Service `id` and everything an edit can cost it, as they are at one moment. A plan and
/// its impact know nothing else, so they never mix two states of the Service.
pub async fn snapshot(state: &AppState, id: &ServiceId) -> ApiResult<ServiceEditSnapshot> {
    let found = state.store.service_edit_snapshot(id, now_ms()).await?;
    found.ok_or_else(|| ApiError::not_found("Service not found"))
}

/// The static OAuth client in `snapshot`. A locked Vault is reported even if there is none.
/// Does not restart the Vault's idle timer.
fn stored_client(
    state: &AppState,
    snapshot: &ServiceEditSnapshot,
) -> MastResult<Option<OAuth21ClientSecretPayload>> {
    state.keyring.peek(&snapshot.service.vault_id)?;
    let Some(sealed) = &snapshot.oauth_client else {
        return Ok(None);
    };
    if sealed.vault_id != snapshot.service.vault_id {
        return Err(MastError::Crypto("Credential binding mismatch".into()));
    }
    state.credentials.peek_sealed(sealed).map(Some)
}

/// Decides on `body` for the Service in `snapshot`, which the caller may edit. Writes nothing,
/// contacts no upstream, and does not restart the Vault's idle timer.
pub fn plan(
    state: &AppState,
    auth: &AuthUser,
    snapshot: ServiceEditSnapshot,
    EditBody(body): EditBody,
) -> ApiResult<EditPlan> {
    let before = &snapshot.service;
    if body
        .expected_service_revision
        .as_ref()
        .is_some_and(|expected| *expected != service_revision(before))
    {
        return Err(ApiError::conflict(
            "the Service changed since this edit was reviewed; review it again",
        ));
    }
    // The Admin opened private addresses for these endpoints, not for any an editor picks.
    // Judged by the saved settings, before this request changes or contacts anything.
    let endpoints_locked =
        service_egress_policy(before).map_or(true, |policy| policy.has_overrides());
    let mut requires_admin = false;
    if endpoints_locked && let Some(client) = &body.oauth_client {
        requires_admin = match stored_client(state, &snapshot) {
            Ok(saved) => !saved.is_some_and(|saved| client.keeps_endpoints(&saved)),
            // An Admin may replace a client that cannot be read.
            Err(_) if auth.user.role == UserRole::Admin => true,
            Err(error) => return Err(error.into()),
        };
        require_egress_admin(auth, requires_admin)?;
    }
    let mut after = before.clone();
    if let Some(name) = body.display_name {
        if name.trim().is_empty() {
            return Err(ApiError::validation("display_name cannot be empty"));
        }
        after.display_name = name.trim().to_owned();
    }
    if let Some(url) = body.upstream_url {
        let parsed = parse_upstream_url(&url)?;
        require_loopback_admin(auth, Some(&parsed))?;
        requires_admin |= reaches_loopback(Some(&parsed));
        if before.upstream_url.as_deref() != Some(parsed.as_str()) {
            require_egress_admin(auth, endpoints_locked)?;
            requires_admin |= endpoints_locked;
            after.upstream_url = Some(parsed);
        }
    }
    if let Some(raw) = body.mcp_transport {
        after.mcp_transport = Some(
            McpTransport::parse(&raw)
                .ok_or_else(|| ApiError::validation("unsupported mcp_transport"))?,
        );
    }
    if let Some(raw) = body.audit_redaction_mode {
        after.audit_redaction_mode = AuditRedactionMode::parse(&raw)
            .ok_or_else(|| ApiError::validation("unsupported audit_redaction_mode"))?;
    }
    if let Some(enabled) = body.enabled {
        after.enabled = enabled;
    }
    let proxy_config_updated = body.proxy_config.is_some();
    if let Some(proxy_patch) = body.proxy_config {
        let patched = service_config::patched(auth, &after, proxy_patch)?;
        after.config_json = patched.config_json;
        requires_admin |= patched.requires_admin;
    }
    let oauth_client = match body.oauth_client {
        Some(client) => {
            state.keyring.peek(&after.vault_id)?;
            // A secret given for one upstream is never carried over to another.
            let existing = if client.keeps_secret() && before.upstream_url == after.upstream_url {
                stored_client(state, &snapshot)?
            } else {
                None
            };
            Some(client.check(&after, existing.as_ref())?)
        }
        None => None,
    };
    let effects = Effects::of(before, &after, oauth_client.is_some());
    Ok(EditPlan {
        before: snapshot,
        after,
        oauth_client,
        proxy_config_updated,
        requires_admin,
        expected_service_revision: body.expected_service_revision,
        effects,
    })
}

impl EditPlan {
    /// What there was to lose when the snapshot was taken, and would be lost by saving.
    pub fn impact(&self, state: &AppState) -> ApiResult<EditImpact> {
        let stored = &self.before;
        let Effects {
            hosts_widened,
            invalidation,
            ends_enrollments,
            ends_approvals,
        } = self.effects;
        let resets = self.effects.resets_binding();
        let client = CredentialKind::Oauth21Client;
        let mut invalidated_credential_kinds = stored.credential_kinds.clone();
        invalidated_credential_kinds.retain(|kind| match invalidation {
            CredentialInvalidation::None => false,
            CredentialInvalidation::TokensOnly => *kind != client,
            // A new client takes the place of the old one.
            CredentialInvalidation::All => *kind != client || self.oauth_client.is_none(),
        });
        let ended = |count: i64| if ends_approvals { count } else { 0 };
        Ok(EditImpact {
            service_revision: service_revision(&stored.service),
            hosts_widened,
            credentials_invalidated: !invalidated_credential_kinds.is_empty(),
            oauth_client_cleared: invalidated_credential_kinds.contains(&client),
            invalidated_credential_kinds,
            oauth_client_secret_cleared: self.drops_client_secret(state)?,
            oauth_flows_cleared: ends_enrollments && stored.pending_oauth_flows > 0,
            discovered_tools_cleared: resets && stored.service.discovered_tools_json.is_some(),
            active_leases_revoked: ended(stored.active_leases),
            pending_approvals_expired: ended(stored.pending_approvals),
        })
    }

    /// Whether the stored OAuth client has a secret that its replacement does without.
    fn drops_client_secret(&self, state: &AppState) -> ApiResult<bool> {
        if self
            .oauth_client
            .as_ref()
            .is_none_or(CheckedClient::has_secret)
        {
            return Ok(false);
        }
        match stored_client(state, &self.before) {
            Ok(stored) => Ok(stored
                .and_then(|stored| stored.client_secret.as_ref().map(|s| !s.is_empty()))
                .unwrap_or(false)),
            // It may have one, and replacing it is how to repair it.
            Err(MastError::Crypto(_)) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    /// Carries the edit out and audits it, if the User may still make it and the Service is
    /// still the one it was reviewed for: discovery can take long. `guard` must have been held
    /// since before the Service was read. Returns the Service as saved.
    pub async fn save(
        self,
        state: &AppState,
        auth: &AuthUser,
        guard: &CredentialGuard,
    ) -> ApiResult<Service> {
        let mut service = self.after;
        let replacement_credential = match self.oauth_client {
            Some(client) => {
                let payload = client.resolve(state, &service).await?;
                let fingerprint = oauth_client_fingerprint(&payload);
                service_config::set_oauth_client_fingerprint(&mut service, Some(fingerprint))?;
                Some(state.credentials.seal(
                    guard,
                    &service,
                    CredentialKind::Oauth21Client,
                    &payload,
                    None,
                    now_ms(),
                )?)
            }
            None => {
                if self.effects.invalidation == CredentialInvalidation::All {
                    service_config::set_oauth_client_fingerprint(&mut service, None)?;
                }
                None
            }
        };
        let oauth_client_updated = replacement_credential.is_some();
        let resets = self.effects.resets_binding();
        service.updated_at = now_ms();
        if resets {
            service.discovered_tools_json = None;
            service.tools_synced_at = None;
        }
        state
            .store
            .apply_service_patch(ServicePatch {
                actor: auth.user.id.clone(),
                requires_admin: self.requires_admin,
                expected_service_revision: self.expected_service_revision,
                service: service.clone(),
                invalidation: self.effects.invalidation,
                clear_oauth_flows: self.effects.ends_enrollments,
                expire_approvals_and_leases: self.effects.ends_approvals,
                clear_discovered_tools: resets,
                replacement_credential,
            })
            .await?;
        state
            .audit(AuditRecord::ServiceUpdated {
                actor: &auth.user.id,
                service: &service,
                credentials_invalidated: resets,
                proxy_config_updated: self.proxy_config_updated,
                oauth_client_updated,
            })
            .await?;
        Ok(service)
    }
}
