//! The header that authenticates MAST with the upstream of a Service.

use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use mast_core::*;
use sha2::{Digest, Sha256};

/// Changes with every write of a Credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Generation([u8; 32]);

impl Generation {
    pub(crate) fn of(credential: &Credential) -> Self {
        Self(Sha256::digest(&credential.ciphertext).into())
    }
}

#[derive(Debug)]
pub struct UpstreamAuthHeader {
    pub header: Option<(HeaderName, HeaderValue)>,
    pub credential_id: Option<CredentialId>,
    pub(crate) generation: Option<Generation>,
}

impl UpstreamAuthHeader {
    /// For a Service that needs no Credential.
    pub(crate) fn none() -> Self {
        Self {
            header: None,
            credential_id: None,
            generation: None,
        }
    }

    pub(crate) fn new(credential: &Credential, name: HeaderName, value: &str) -> MastResult<Self> {
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| MastError::UpstreamAuth("Invalid upstream Credential header".into()))?;
        value.set_sensitive(true);
        Ok(Self {
            header: Some((name, value)),
            credential_id: Some(credential.id.clone()),
            generation: Some(Generation::of(credential)),
        })
    }

    pub(crate) fn bearer(credential: &Credential, token: &str) -> MastResult<Self> {
        if token.is_empty() {
            return Err(MastError::UpstreamAuth("Empty upstream Credential".into()));
        }
        let value = SecretString::new(format!("Bearer {token}"));
        Self::new(credential, AUTHORIZATION, value.expose_secret())
    }

    /// Whether this was made from `credential` as it is stored now.
    pub(crate) fn is_from(&self, credential: &Credential) -> bool {
        self.credential_id.as_ref() == Some(&credential.id)
            && self.generation == Some(Generation::of(credential))
    }
}
