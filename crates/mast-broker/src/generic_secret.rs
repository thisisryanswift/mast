use std::{collections::BTreeMap, sync::Arc};

use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_policy::PolicyDecision;
use mast_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    access::{Access, load_context, require_same_endpoint},
    credentials,
};

#[derive(Deserialize, Serialize)]
pub struct GenericLoginPayload {
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub custom_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_break_glass_checkout: bool,
}

impl ZeroizeOnDrop for GenericLoginPayload {}

impl Drop for GenericLoginPayload {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.url.zeroize();
        self.notes.zeroize();
        wipe_fields(&mut self.custom_fields);
    }
}

/// Contains raw Credential material and may only be returned on authorized checkout.
#[derive(Serialize)]
pub struct GenericLoginCheckout {
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub custom_fields: BTreeMap<String, String>,
}

impl ZeroizeOnDrop for GenericLoginCheckout {}

impl Drop for GenericLoginCheckout {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.url.zeroize();
        wipe_fields(&mut self.custom_fields);
    }
}

fn wipe_fields(fields: &mut BTreeMap<String, String>) {
    for (mut name, mut value) in std::mem::take(fields) {
        name.zeroize();
        value.zeroize();
    }
}

pub struct GenericSecretBroker<S> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
}

impl<S: Store> GenericSecretBroker<S> {
    pub fn new(store: Arc<S>, keyring: Arc<VaultKeyRing>) -> Self {
        Self { store, keyring }
    }

    pub async fn store_generic_login(
        &self,
        service: &Service,
        payload: &GenericLoginPayload,
        now_ms: i64,
    ) -> MastResult<CredentialId> {
        if payload.password.is_empty() {
            return Err(MastError::Validation("password required".into()));
        }
        credentials::write(
            &*self.store,
            &self.keyring,
            service,
            CredentialKind::GenericLogin,
            payload,
            now_ms,
        )
        .await
    }

    /// Both the Service and the encrypted Credential must opt into checkout.
    /// The JIT decision must come from the trusted approval hook for this exact call.
    #[allow(clippy::too_many_arguments)]
    pub async fn checkout_break_glass(
        &self,
        agent: &Agent,
        vault: &Vault,
        service: &Service,
        grant: &Grant,
        reason: &str,
        jit_hook_decision_allowed: bool,
        now_ms: i64,
    ) -> MastResult<GenericLoginCheckout> {
        let (active_agent, active_vault, active_service) =
            load_context(&*self.store, &agent.id, &service.id).await?;
        if active_vault.id != vault.id {
            return Err(MastError::Forbidden(
                "Service is outside the requested Vault".into(),
            ));
        }
        let agent = &active_agent;
        let vault = &active_vault;
        let requested = service;
        let service = &active_service;
        let access = Access {
            agent,
            vault,
            service,
            now_ms,
        };
        let mut credential_id = None;
        let outcome = async {
            let forbidden = || MastError::Forbidden("break-glass checkout denied".into());
            require_same_endpoint(requested, service)?;
            let grant = access.grant(&*self.store, Some(grant)).await?;
            let config: serde_json::Value = serde_json::from_str(&service.config_json)
                .map_err(|_| MastError::Validation("invalid Service config".into()))?;
            if config["allow_break_glass_checkout"].as_bool() != Some(true) {
                return Err(forbidden());
            }
            if reason.trim().is_empty()
                || reason.len() > 4096
                || reason.chars().any(char::is_control)
            {
                return Err(MastError::Validation("invalid checkout reason".into()));
            }
            let args = json!({"reason": reason});
            let decision = access
                .policy(&*self.store, &grant, "secret:checkout", &args)
                .await?;
            if matches!(decision, PolicyDecision::Deny { .. }) {
                return Err(forbidden());
            }
            let row =
                credentials::find(&*self.store, service, CredentialKind::GenericLogin).await?;
            credential_id = Some(row.id.clone());
            let mut payload: GenericLoginPayload = credentials::read(&self.keyring, row, now_ms)?;
            if !payload.allow_break_glass_checkout || payload.password.is_empty() {
                return Err(forbidden());
            }
            if matches!(decision, PolicyDecision::Ask { .. }) && !jit_hook_decision_allowed {
                let hash = compute_call_hash(
                    agent.id.as_str(),
                    service.id.as_str(),
                    "secret:checkout",
                    &args,
                );
                self.store
                    .try_consume_matching_lease(&grant.id, "secret:checkout", &hash, now_ms)
                    .await?
                    .ok_or_else(forbidden)?;
            }
            Ok(GenericLoginCheckout {
                username: std::mem::take(&mut payload.username),
                password: std::mem::take(&mut payload.password),
                url: payload.url.take(),
                custom_fields: std::mem::take(&mut payload.custom_fields),
            })
        }
        .await;
        // The reason is caller-controlled and can itself contain Credential material.
        let reason = if reason.trim().is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        access
            .audit(
                &*self.store,
                "secret.break_glass_checkout",
                credential_id,
                "secret:checkout",
                &outcome,
                json!({ "reason": reason }),
            )
            .await?;
        outcome
    }
}
