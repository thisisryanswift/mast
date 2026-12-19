use std::sync::Arc;

use mast_core::MastResult;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{ClientConfig, NamedGroup, RootCertStore};

use crate::envelope::crypto_error;

/// Build a client with an empty trust store that fails certificate validation
/// until the caller supplies trust anchors via the custom-roots helper.
pub fn pq_tls_client_config() -> MastResult<ClientConfig> {
    pq_tls_client_config_with_roots(RootCertStore::empty())
}

pub fn pq_tls_client_config_with_roots(roots: RootCertStore) -> MastResult<ClientConfig> {
    let provider = aws_lc_rs::default_provider();
    if !supports_pq(&provider) {
        return Err(crypto_error("AWS-LC provider lacks X25519MLKEM768"));
    }
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| crypto_error("TLS protocol configuration failed"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Install the default AWS-LC provider if the process has no provider yet.
/// An existing provider is accepted only when it offers the required group.
pub fn install_pq_crypto_provider() -> MastResult<()> {
    if CryptoProvider::get_default().is_none() {
        let provider = aws_lc_rs::default_provider();
        if !supports_pq(&provider) {
            return Err(crypto_error("AWS-LC provider lacks X25519MLKEM768"));
        }
        // Another thread may win the installation race. Check the active provider below.
        let _ = provider.install_default();
    }
    if !pq_kex_groups_enabled() {
        return Err(crypto_error("installed TLS provider lacks X25519MLKEM768"));
    }
    Ok(())
}

/// Consult the installed provider, or the AWS-LC default before installation.
pub fn pq_kex_groups_enabled() -> bool {
    CryptoProvider::get_default().map_or_else(
        || supports_pq(&aws_lc_rs::default_provider()),
        |provider| supports_pq(provider),
    )
}

fn supports_pq(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| group.name() == NamedGroup::X25519MLKEM768)
}
