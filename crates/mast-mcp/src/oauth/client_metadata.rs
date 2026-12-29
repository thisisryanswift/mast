//! MAST's identity where an authorization server supports Client ID Metadata Documents.

use mast_egress::embedded_ipv4;
use serde::Serialize;

use crate::endpoint::endpoint_url;

/// MAST's own public Client ID Metadata Document, served at its `client_id`. It is the same
/// for every User and Vault, so it must never hold anything private.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClientMetadataDocument {
    pub client_id: String,
    pub client_name: &'static str,
    pub client_uri: String,
    pub redirect_uris: [String; 1],
    pub grant_types: [&'static str; 2],
    pub response_types: [&'static str; 1],
    pub token_endpoint_auth_method: &'static str,
}

impl ClientMetadataDocument {
    /// `None` unless `public_base_url` is an `https://` URL that could be reached from
    /// elsewhere. Whether an authorization server really can reach it is not known here.
    pub fn new(public_base_url: &str) -> Option<Self> {
        let base = endpoint_url(public_base_url).ok()?;
        let local = match base.host()? {
            url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_unspecified(),
            url::Host::Ipv6(ip) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || embedded_ipv4(ip).iter().any(|ip| ip.is_loopback())
            }
            url::Host::Domain(name) => {
                let name = name.trim_end_matches('.');
                name == "localhost" || name.ends_with(".localhost")
            }
        };
        if base.scheme() != "https" || base.query().is_some() || local {
            return None;
        }
        let base = base.as_str().trim_end_matches('/');
        Some(Self {
            client_id: format!("{base}/oauth/client-metadata.json"),
            client_name: "MAST",
            client_uri: base.to_owned(),
            redirect_uris: [format!("{base}/oauth/callback")],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
        })
    }
}
