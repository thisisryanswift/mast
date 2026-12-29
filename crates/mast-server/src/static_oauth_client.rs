//! The static OAuth client a User registers for a Service: what a request may say about it,
//! and the payload that is stored.
//!
//! [`OAuthClientBody::check`] decides everything that needs no network, so that a preview and a
//! save refuse the same requests. [`CheckedClient::resolve`] then discovers what was left out.

use mast_core::*;
use mast_mcp::{
    OAuth21ClientSecretPayload, discovery_resource, service_egress_policy, static_client_scopes,
};
use serde::{Deserialize, Deserializer};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{ApiError, ApiResult};
use crate::routes::double_option;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct OAuthClientBody {
    client_id: String,
    /// `Some(None)` if it was sent as `null`.
    #[serde(default, deserialize_with = "zeroizing")]
    client_secret: Option<Option<Zeroizing<String>>>,
    /// Stands for a `client_secret` in a preview, which need not be told the secret. Nothing
    /// can be saved with it, whatever its value.
    #[serde(default, deserialize_with = "double_option")]
    client_secret_withheld: Option<Option<bool>>,
    /// On PATCH, when `client_secret` is omitted and `preserve_client_secret` is true,
    /// carry forward the currently stored `Oauth21Client` secret instead of clearing it.
    #[serde(default)]
    preserve_client_secret: bool,
    #[serde(default)]
    scopes: Vec<String>,
    authorize_url: Option<String>,
    token_url: Option<String>,
    issuer: Option<String>,
    token_auth_method: Option<String>,
}

enum ClientSecret {
    None,
    New(Zeroizing<String>),
    Withheld,
    /// The one already stored, which may only go to the token endpoint it is stored for.
    Kept {
        secret: Option<Zeroizing<String>>,
        token_endpoint: String,
    },
}

/// A client that passed every check but discovery.
pub struct CheckedClient {
    client_id: String,
    secret: ClientSecret,
    authorize_url: Option<String>,
    token_url: Option<String>,
    issuer: Option<String>,
    scopes: Vec<String>,
    basic_auth: bool,
}

impl OAuthClientBody {
    /// Whether this names exactly the saved endpoints, so that using it neither runs
    /// discovery nor contacts anything new.
    pub fn keeps_endpoints(&self, saved: &OAuth21ClientSecretPayload) -> bool {
        let same = |raw: &Option<String>, saved: Option<&str>| {
            let raw = raw.as_deref().map(str::trim).filter(|raw| !raw.is_empty());
            let normalized = raw.and_then(|raw| Url::parse(raw).ok()).map(String::from);
            raw.is_some() == normalized.is_some()
                && (normalized.as_deref() == saved || raw == saved)
        };
        same(&self.authorize_url, Some(&saved.authorization_endpoint))
            && same(&self.token_url, Some(&saved.token_endpoint))
            && same(&self.issuer, saved.issuer.as_deref())
    }

    /// Refuses a request that only a preview may make. Call it first when saving.
    pub fn require_savable(&self) -> ApiResult<()> {
        if self.client_secret_withheld.is_some() {
            return Err(withheld_from_a_save());
        }
        Ok(())
    }

    fn withholds_secret(&self) -> bool {
        self.client_secret_withheld == Some(Some(true))
    }

    /// Whether [`Self::check`] needs the stored client.
    pub fn keeps_secret(&self) -> bool {
        self.preserve_client_secret
            && !self.withholds_secret()
            && !matches!(&self.client_secret, Some(Some(secret)) if !secret.is_empty())
    }

    /// Checks the client for `service`. `existing` is the stored one, if its secret may be kept.
    pub fn check(
        self,
        service: &Service,
        existing: Option<&OAuth21ClientSecretPayload>,
    ) -> ApiResult<CheckedClient> {
        // An empty one or `null` too: it says that there is no secret, and the flag that there is.
        if self.withholds_secret() && self.client_secret.is_some() {
            return Err(ApiError::validation(
                "oauth_client.client_secret and client_secret_withheld exclude each other",
            ));
        }
        if service.auth_mode != AuthMode::Oauth21 {
            return Err(ApiError::validation(
                "oauth_client is only supported for auth_mode = oauth21",
            ));
        }
        let (keeps_secret, withheld) = (self.keeps_secret(), self.withholds_secret());
        let client_id = self.client_id.trim().to_owned();
        if client_id.is_empty() {
            return Err(ApiError::validation("oauth_client.client_id is required"));
        }
        let scopes = static_client_scopes(&self.scopes)?;
        let basic_auth = parse_token_auth_method(self.token_auth_method.as_deref())?;
        let authorize_url = optional_url("oauth_client.authorize_url", self.authorize_url)?;
        let token_url = optional_url("oauth_client.token_url", self.token_url)?;
        let issuer = optional_url("oauth_client.issuer", self.issuer)?;
        if authorize_url.is_none() || token_url.is_none() {
            // What discovery would refuse before it contacts anything.
            let upstream = service.upstream_url.as_deref().ok_or_else(|| {
                ApiError::validation("upstream_url is required for OAuth discovery")
            })?;
            discovery_resource(upstream)?;
            service_egress_policy(service)?;
        }
        let sent = self.client_secret.flatten();
        let secret = match sent.filter(|secret| !secret.is_empty()) {
            Some(secret) => ClientSecret::New(secret),
            None if withheld => ClientSecret::Withheld,
            None if keeps_secret => {
                let Some(existing) = existing else {
                    return Err(ApiError::validation(
                        "Cannot preserve client_secret without an existing static OAuth client on the same upstream",
                    ));
                };
                if existing.client_id != client_id
                    || token_url
                        .as_ref()
                        .is_some_and(|url| *url != existing.token_endpoint)
                {
                    return Err(secret_is_for_another_client());
                }
                ClientSecret::Kept {
                    secret: existing.client_secret.clone().map(Zeroizing::new),
                    token_endpoint: existing.token_endpoint.clone(),
                }
            }
            None => ClientSecret::None,
        };
        let without_secret = matches!(
            secret,
            ClientSecret::None | ClientSecret::Kept { secret: None, .. }
        );
        if basic_auth && without_secret {
            return Err(ApiError::validation(
                "oauth_client.token_auth_method 'basic' requires client_secret",
            ));
        }
        Ok(CheckedClient {
            client_id,
            secret,
            authorize_url,
            token_url,
            issuer,
            scopes,
            basic_auth,
        })
    }
}

impl CheckedClient {
    /// Whether it authenticates with a secret, new or kept, once it is saved.
    pub fn has_secret(&self) -> bool {
        !matches!(self.secret, ClientSecret::None)
    }

    /// The payload to store. Contacts the upstream of `service` for endpoints left out.
    pub async fn resolve(
        self,
        state: &AppState,
        service: &Service,
    ) -> ApiResult<OAuth21ClientSecretPayload> {
        if matches!(self.secret, ClientSecret::Withheld) {
            return Err(withheld_from_a_save());
        }
        let (authorization_endpoint, token_endpoint, issuer) =
            match (self.authorize_url, self.token_url) {
                (Some(authorize), Some(token)) => (authorize, token, self.issuer),
                (authorize, token) => {
                    let upstream = service.upstream_url.as_deref().ok_or_else(|| {
                        ApiError::validation("upstream_url is required for OAuth discovery")
                    })?;
                    let metadata = state
                        .upstream_oauth
                        .discover(upstream, &service_egress_policy(service)?)
                        .await?;
                    (
                        authorize.unwrap_or(metadata.authorization_endpoint.clone()),
                        token.unwrap_or(metadata.token_endpoint.clone()),
                        self.issuer.or(Some(metadata.issuer.clone())),
                    )
                }
            };
        let client_secret = match self.secret {
            ClientSecret::New(secret) => Some(secret),
            ClientSecret::Kept {
                secret,
                token_endpoint: saved,
            } => {
                if saved != token_endpoint {
                    return Err(secret_is_for_another_client());
                }
                secret
            }
            ClientSecret::None | ClientSecret::Withheld => None,
        };
        Ok(OAuth21ClientSecretPayload {
            client_id: self.client_id,
            // Moved, not copied: the payload zeroizes it from here on.
            client_secret: client_secret.map(|mut secret| std::mem::take(&mut *secret)),
            authorization_endpoint,
            token_endpoint,
            issuer,
            scopes: self.scopes,
            basic_auth: self.basic_auth,
        })
    }
}

fn zeroizing<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Zeroizing<String>>>, D::Error> {
    let sent: Option<Option<String>> = double_option(deserializer)?;
    Ok(sent.map(|secret| secret.map(Zeroizing::new)))
}

fn withheld_from_a_save() -> ApiError {
    ApiError::validation(
        "oauth_client.client_secret_withheld is only for previews; send client_secret without it",
    )
}

fn secret_is_for_another_client() -> ApiError {
    ApiError::validation(
        "Cannot preserve existing client_secret when client_id or token_url changes; provide a new client_secret or omit preserve_client_secret",
    )
}

fn parse_token_auth_method(raw: Option<&str>) -> ApiResult<bool> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("post") | Some("client_secret_post") => Ok(false),
        Some("basic") | Some("client_secret_basic") => Ok(true),
        Some(_) => Err(ApiError::validation(
            "oauth_client.token_auth_method must be 'post' or 'basic'",
        )),
    }
}

/// An endpoint of the client, or `None` if it was left out or blank.
fn optional_url(field: &str, raw: Option<String>) -> ApiResult<Option<String>> {
    let Some(raw) = raw.as_deref().map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let url =
        Url::parse(raw).map_err(|_| ApiError::validation(format!("{field} is not a valid URL")))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::validation(format!(
            "{field} must be an http(s) URL without credentials or fragment"
        )));
    }
    Ok(Some(url.to_string()))
}
