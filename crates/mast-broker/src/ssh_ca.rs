use std::sync::Arc;

use mast_access::credential::{CredentialGuard, CredentialSlots};
use mast_core::*;
use mast_store::Store;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ssh_key::{
    Algorithm, LineEnding, PrivateKey, PublicKey,
    certificate::{Builder, CertType},
    getrandom::SysRng,
    rand_core::UnwrapErr,
};
use zeroize::ZeroizeOnDrop;

use crate::{
    access::{Access, audited, load_context, require_allow, require_same_endpoint},
    credentials,
};

#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub struct SshCaSecretPayload {
    pub private_key_openssh: String,
    pub public_key_openssh: String,
}

impl SshCaSecretPayload {
    /// A new Ed25519 CA key pair, which is not stored anywhere yet.
    pub fn generate() -> MastResult<Self> {
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
            .map_err(ssh_crypto_error)?;
        Ok(Self {
            private_key_openssh: key
                .to_openssh(LineEnding::LF)
                .map_err(ssh_crypto_error)?
                .to_string(),
            public_key_openssh: key.public_key().to_openssh().map_err(ssh_crypto_error)?,
        })
    }
}

#[derive(Deserialize, Serialize)]
pub struct SshSignRequest {
    pub public_key: String,
    pub principals: Vec<String>,
    pub ttl_seconds: Option<u64>,
    pub force_command: Option<String>,
    pub source_address: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SshSignResponse {
    pub certificate: String,
    pub ca_public_key: String,
    pub serial: u64,
    pub serial_str: String,
    pub valid_after: u64,
    pub valid_before: u64,
    pub principals: Vec<String>,
}

pub struct SshCaBroker<S> {
    store: Arc<S>,
    slots: Arc<CredentialSlots<S>>,
}

impl<S: Store> SshCaBroker<S> {
    /// `slots` must be the instance every other user of these Services' Credentials has.
    pub fn new(store: Arc<S>, slots: Arc<CredentialSlots<S>>) -> Self {
        Self { store, slots }
    }

    pub async fn generate_and_store_ca(
        &self,
        guard: &CredentialGuard,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<String> {
        require_ssh_service(service)?;
        let payload = SshCaSecretPayload::generate()?;
        let kind = CredentialKind::SshCaKey;
        self.slots
            .store(guard, service, kind, &payload, None, now_ms)
            .await?;
        Ok(payload.public_key_openssh.clone())
    }

    pub async fn get_ca_public_key(&self, service: &Service) -> MastResult<String> {
        require_ssh_service(service)?;
        let row = credentials::find(&self.slots, service, CredentialKind::SshCaKey).await?;
        let mut payload: SshCaSecretPayload =
            credentials::read(&self.slots, &row, credentials::now_ms())?;
        Ok(std::mem::take(&mut payload.public_key_openssh))
    }

    pub async fn sign_user_certificate(
        &self,
        target: CallTarget<'_>,
        grant: &Grant,
        req: SshSignRequest,
        now_ms: i64,
    ) -> MastResult<SshSignResponse> {
        let CallTarget {
            agent,
            token,
            vault,
            service,
        } = target;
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
            token,
            vault,
            service,
            now_ms,
        };
        let mut credential_id = None;
        let ttl = req.ttl_seconds.unwrap_or(300).max(60);
        let principals_valid = !req.principals.is_empty()
            && req.principals.len() <= 64
            && req.principals.iter().all(|name| {
                !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
            });
        let outcome = async {
            let grant = access.grant(&*self.store, Some(grant)).await?;
            require_same_endpoint(requested, service)?;
            require_ssh_service(service)?;
            if !principals_valid || ttl > 900 {
                return Err(MastError::Validation("invalid SSH principals or TTL".into()));
            }
            if req.force_command.as_ref().is_some_and(|command| command.is_empty() || command.len() > 4096 || command.chars().any(char::is_control))
                || req.source_address.as_ref().is_some_and(|addresses| addresses.len() > 4096 || !addresses.split(',').all(|address| address.parse::<ipnet::IpNet>().is_ok() || address.parse::<std::net::IpAddr>().is_ok()))
                || req.public_key.len() > 16 * 1024
            {
                return Err(MastError::Validation("invalid SSH certificate options or public key".into()));
            }
            let args = json!({"principals": req.principals, "ttl_seconds": ttl, "force_command": req.force_command, "source_address": req.source_address});
            require_allow(access.policy(&*self.store, &grant, "ssh:sign", &args).await?)?;
            let public_key = PublicKey::from_openssh(&req.public_key)
                .map_err(|_| MastError::Validation("invalid OpenSSH public key".into()))?;
            let row = credentials::find(&self.slots, service, CredentialKind::SshCaKey).await?;
            credential_id = Some(row.id.clone());
            let payload: SshCaSecretPayload = credentials::read(&self.slots, &row, now_ms)?;
            let key = PrivateKey::from_openssh(&payload.private_key_openssh).map_err(ssh_crypto_error)?;
            let valid_after = u64::try_from(now_ms).map_err(|_| MastError::Validation("invalid certificate time".into()))? / 1000;
            let valid_before = valid_after + ttl;
            let serial = OsRng.next_u64().max(1);
            let mut builder = Builder::new_with_random_nonce(&mut UnwrapErr(SysRng), public_key.key_data().clone(), valid_after, valid_before).map_err(ssh_crypto_error)?;
            builder.serial(serial).map_err(ssh_crypto_error)?;
            builder.cert_type(CertType::User).map_err(ssh_crypto_error)?;
            builder.key_id(agent.id.as_str()).map_err(ssh_crypto_error)?;
            for principal in &req.principals {
                builder.valid_principal(principal).map_err(ssh_crypto_error)?;
            }
            if let Some(command) = &req.force_command {
                builder.critical_option("force-command", command).map_err(ssh_crypto_error)?;
            }
            if let Some(addresses) = &req.source_address {
                builder.critical_option("source-address", addresses).map_err(ssh_crypto_error)?;
            }
            let certificate = builder.sign(&key).and_then(|cert| cert.to_openssh()).map_err(ssh_crypto_error)?;
            Ok(SshSignResponse {
                certificate, ca_public_key: key.public_key().to_openssh().map_err(ssh_crypto_error)?,
                serial, serial_str: serial.to_string(), valid_after, valid_before, principals: req.principals.clone(),
            })
        }.await;
        self.store
            .append_audit_event(
                AuditRecord::SshCertSigned {
                    target: access.target(),
                    credential: credential_id.as_ref(),
                    principals: &req.principals,
                    ttl_seconds: ttl,
                    serial: audited(&outcome).map(|signed| signed.serial),
                }
                .at(access.now_ms),
            )
            .await?;
        outcome
    }
}

fn require_ssh_service(service: &Service) -> MastResult<()> {
    if service.service_kind != ServiceKind::SshTarget {
        return Err(MastError::Validation(
            "SSH CA requires an SSH Service".into(),
        ));
    }
    Ok(())
}

fn ssh_crypto_error(_: ssh_key::Error) -> MastError {
    MastError::Crypto("OpenSSH certificate operation failed".into())
}
