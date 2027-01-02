use std::{collections::BTreeMap, sync::Arc};

use mast_access::credential::{CredentialGuard, CredentialSlots};
use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_jit::{
    CapabilityCall, CapabilityDecision, CredentialUse, Denial, JitApprovalHook, PendingApproval,
    PreparedCredential, Unprepared, decide_capability,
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
    pub agent_token: Option<&'a AgentTokenAttribution>,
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
    slots: Arc<CredentialSlots<S>>,
}

impl<S: Store> GenericSecretBroker<S> {
    /// `slots` must be the instance every other user of these Services' Credentials has.
    pub fn new(store: Arc<S>, keyring: Arc<VaultKeyRing>, slots: Arc<CredentialSlots<S>>) -> Self {
        Self {
            store,
            keyring,
            slots,
        }
    }

    pub async fn store_generic_login(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        payload: &GenericLoginPayload,
        now_ms: i64,
    ) -> MastResult<CredentialId> {
        if payload.password.is_empty() {
            return Err(MastError::Validation("password required".into()));
        }
        let kind = CredentialKind::GenericLogin;
        let stored = self
            .slots
            .store(guard, service, kind, payload, None, now_ms)
            .await?;
        Ok(stored.id)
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
            token: request.agent_token,
            vault: &vault,
            service: &service,
            now_ms,
        };
        // The reason is caller-controlled and can itself contain Credential material: approvers
        // can read it, but history, alerts and Audit Events only get its length.
        let summary = json!({ "reason_length": reason.len() });
        let grant = match self.checkout_grant(&access, &request).await {
            Ok(grant) => grant,
            Err(error) => return self.refuse(&access, &summary, error).await,
        };
        let call = CapabilityCall {
            token: request.token,
            agent: &agent,
            agent_token: request.agent_token,
            vault: &vault,
            service: &service,
            grant: &grant,
            capability: CAPABILITY,
            args: &CallArgs::new(json!({ "reason": reason })),
            summary_args: Some(&summary),
            credential_use: CredentialUse::Disclosed,
            kind: CapabilityKind::SecretCheckout,
            now_ms,
        };
        let prepare = self.prepare(&service, now_ms);
        match decide_capability(&*self.store, &self.keyring, jit, &call, prepare).await {
            Ok(CapabilityDecision::Allowed(call)) => Ok(Checkout::Released(call.payload)),
            Ok(CapabilityDecision::PendingApproval(approval)) => {
                Ok(Checkout::PendingApproval(approval))
            }
            Ok(CapabilityDecision::Denied(denial)) => Err(refusal(denial)),
            Err(error) => self.refuse(&access, &summary, error).await,
        }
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

    /// The login of `service`, if that may be disclosed at all.
    async fn prepare(
        &self,
        service: &Service,
        asked_at: i64,
    ) -> Result<PreparedCredential<GenericLoginCheckout>, Unprepared> {
        let row = credentials::find(&self.slots, service, CredentialKind::GenericLogin).await?;
        let credential_id = Some(row.id.clone());
        let now_ms = mast_core::now_ms().max(asked_at);
        let login = credentials::read(&self.slots, &row, now_ms).and_then(
            |mut login: GenericLoginPayload| {
                if !login.allow_break_glass_checkout || login.password.is_empty() {
                    return Err(forbidden());
                }
                Ok(GenericLoginCheckout {
                    username: std::mem::take(&mut login.username),
                    password: std::mem::take(&mut login.password),
                    url: login.url.take(),
                    custom_fields: std::mem::take(&mut login.custom_fields),
                })
            },
        );
        match login {
            Ok(payload) => Ok(PreparedCredential {
                credential_id,
                payload,
            }),
            Err(error) => Err(Unprepared {
                credential_id,
                error,
            }),
        }
    }

    /// Records a request that never got to a decision.
    async fn refuse(
        &self,
        access: &Access<'_>,
        summary: &Value,
        error: MastError,
    ) -> MastResult<Checkout> {
        let mode = access.service.audit_redaction_mode;
        let refused = AuditRecord::CheckoutRefused {
            target: access.target(),
            code: error.api_code(),
            record: &CallRecord::undecided(CAPABILITY, summary, mode),
        };
        let now = mast_core::now_ms().max(access.now_ms);
        self.store.append_audit_event(refused.at(now)).await?;
        Err(error)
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
        Denial::VaultLocked => MastError::VaultLocked("vault is locked".into()),
        Denial::CredentialUnavailable(error) => error,
    }
}
