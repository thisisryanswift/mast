use std::{collections::BTreeMap, sync::Arc};

use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_jit::{
    CallRecord, CapabilityCall, CapabilityDecision, Denial, JitApprovalHook, PendingApproval,
    decide_capability,
};
use mast_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

/// An Agent that was authenticated with `token` asks for the login of `service`.
pub struct CheckoutRequest<'a> {
    pub token: &'a SecretString,
    pub agent: &'a Agent,
    pub vault: &'a Vault,
    pub service: &'a Service,
    pub grant: &'a Grant,
    pub reason: &'a str,
    pub now_ms: i64,
}

pub enum Checkout {
    Released(GenericLoginCheckout),
    PendingApproval(PendingApproval),
}

const EVENT: &str = "secret.break_glass_checkout";
const CAPABILITY: &str = "secret:checkout";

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

    /// Both the Service and the encrypted Credential must opt into checkout. On an `ask` Policy
    /// Rule without a matching Lease, this asks for approval through `jit` and waits.
    pub async fn checkout_break_glass(
        &self,
        jit: &dyn JitApprovalHook,
        request: CheckoutRequest<'_>,
    ) -> MastResult<Checkout> {
        let CheckoutRequest { reason, now_ms, .. } = request;
        let (agent, vault, service) =
            load_context(&*self.store, &request.agent.id, &request.service.id).await?;
        if vault.id != request.vault.id {
            return Err(MastError::Forbidden(
                "Service is outside the requested Vault".into(),
            ));
        }
        let access = Access {
            agent: &agent,
            vault: &vault,
            service: &service,
            now_ms,
        };
        // The reason is caller-controlled and can itself contain Credential material: approvers
        // can read it, but history, alerts and Audit Events only get its length.
        let summary = json!({ "reason_length": reason.len() });
        let undecided = CallRecord::undecided(&summary, service.audit_redaction_mode);
        let grant = match self.checkout_grant(&access, &request).await {
            Ok(grant) => grant,
            Err(error) => {
                let refused = Err(error);
                self.audit(&access, None, &undecided, &refused).await?;
                return refused;
            }
        };
        let call = CapabilityCall {
            token: request.token,
            agent: &agent,
            vault: &vault,
            service: &service,
            grant: &grant,
            capability: CAPABILITY,
            args: &CallArgs::new(json!({ "reason": reason })),
            summary_args: Some(&summary),
            event_type: EVENT,
            now_ms,
        };
        let record = match decide_capability(&*self.store, &self.keyring, jit, &call).await {
            Ok(CapabilityDecision::Allowed(record)) => record,
            Ok(CapabilityDecision::PendingApproval(approval)) => {
                return Ok(Checkout::PendingApproval(approval));
            }
            Ok(CapabilityDecision::Denied(denial)) => return Err(refusal(denial)),
            Err(error) => {
                let refused = Err(error);
                self.audit(&access, None, &undecided, &refused).await?;
                return refused;
            }
        };
        // A hold may have passed since.
        let access = Access {
            now_ms: mast_core::now_ms().max(now_ms),
            ..access
        };
        let mut credential_id = None;
        let released = self.release(&access, &mut credential_id).await;
        self.audit(&access, credential_id, &record, &released)
            .await?;
        released
    }

    /// The Grant to check out with, if checkout is enabled at all and the request is valid.
    async fn checkout_grant(
        &self,
        access: &Access<'_>,
        request: &CheckoutRequest<'_>,
    ) -> MastResult<Grant> {
        require_same_endpoint(request.service, access.service)?;
        let grant = access.grant(&*self.store, Some(request.grant)).await?;
        let config: Value = serde_json::from_str(&access.service.config_json)
            .map_err(|_| MastError::Validation("invalid Service config".into()))?;
        if config["allow_break_glass_checkout"].as_bool() != Some(true) {
            return Err(forbidden());
        }
        let reason = request.reason;
        if reason.trim().is_empty() || reason.len() > 4096 || reason.chars().any(char::is_control) {
            return Err(MastError::Validation("invalid checkout reason".into()));
        }
        Ok(grant)
    }

    /// Only for a call that was decided to be allowed.
    async fn release(
        &self,
        access: &Access<'_>,
        credential_id: &mut Option<CredentialId>,
    ) -> MastResult<Checkout> {
        let row =
            credentials::find(&*self.store, access.service, CredentialKind::GenericLogin).await?;
        *credential_id = Some(row.id.clone());
        let mut payload: GenericLoginPayload =
            credentials::read(&self.keyring, row, access.now_ms)?;
        if !payload.allow_break_glass_checkout || payload.password.is_empty() {
            return Err(forbidden());
        }
        Ok(Checkout::Released(GenericLoginCheckout {
            username: std::mem::take(&mut payload.username),
            password: std::mem::take(&mut payload.password),
            url: payload.url.take(),
            custom_fields: std::mem::take(&mut payload.custom_fields),
        }))
    }

    async fn audit(
        &self,
        access: &Access<'_>,
        credential_id: Option<CredentialId>,
        record: &CallRecord,
        outcome: &MastResult<Checkout>,
    ) -> MastResult<()> {
        let mut meta = record.metadata();
        meta["reason"] = json!("[REDACTED]");
        access
            .audit(
                &*self.store,
                EVENT,
                credential_id,
                CAPABILITY,
                outcome,
                meta,
            )
            .await
    }
}

fn forbidden() -> MastError {
    MastError::Forbidden("break-glass checkout denied".into())
}

fn refusal(denial: Denial) -> MastError {
    match denial {
        Denial::Policy { .. } => forbidden(),
        Denial::Approval { .. } => MastError::Forbidden("Checkout denied".into()),
        Denial::RateLimited { reason } => MastError::RateLimited(reason),
        Denial::TokenLapsed => MastError::Unauthorized("Agent token is no longer valid".into()),
        Denial::AccessWithdrawn => MastError::Forbidden("no active Grant for this Service".into()),
        Denial::ServiceChanged => {
            MastError::Conflict("service endpoint changed concurrently; retry".into())
        }
        Denial::VaultLocked => MastError::VaultLocked("vault was locked during checkout".into()),
    }
}
