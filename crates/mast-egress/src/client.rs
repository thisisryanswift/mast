use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mast_core::{MastError, MastResult};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Body, Method, RequestBuilder, Response};
use rustls::RootCertStore;
use serde::Serialize;
use url::Url;

use crate::policy::{EgressPolicy, check_addresses, check_url_literal, lookup};

/// Policies come from stored configuration, so only a runaway caller reaches this.
const MAX_CLIENTS: usize = 256;
/// Idle connections kept per upstream and client, and for how long.
const MAX_IDLE_PER_HOST: usize = 8;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Resolves through the operating system.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            // The connector replaces port 0 with the request's port.
            let addresses = lookup(name.as_str(), 0).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// Refuses a DNS answer outright when it is empty or contains any blocked address. The
/// connector uses exactly the addresses returned here, so there is no second lookup to race.
pub struct GuardedResolver {
    policy: Arc<EgressPolicy>,
    inner: Arc<dyn Resolve>,
}

impl GuardedResolver {
    pub fn new(policy: EgressPolicy, inner: Arc<dyn Resolve>) -> Self {
        Self {
            policy: Arc::new(policy),
            inner,
        }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let answer = self.inner.resolve(name);
        let policy = self.policy.clone();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = answer.await?.collect();
            check_addresses(&addresses, &policy)?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// `None` leaves that phase unbounded; callers then set a timeout per request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EgressTimeouts {
    /// DNS, TCP and TLS together.
    pub connect: Duration,
    /// Longest silence while reading a response.
    pub read: Option<Duration>,
    /// Whole request, including the response body.
    pub total: Option<Duration>,
}

impl Default for EgressTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            read: None,
            total: None,
        }
    }
}

/// An HTTP client bound to one [`EgressPolicy`]. It never uses a proxy, never follows
/// redirects, and offers `X25519MLKEM768`. The inner client stays private because it would
/// connect to IP literals unchecked.
#[derive(Clone)]
pub struct EgressClient {
    client: reqwest::Client,
    policy: Arc<EgressPolicy>,
}

impl fmt::Debug for EgressClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressClient")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl EgressClient {
    fn build(
        policy: EgressPolicy,
        timeouts: EgressTimeouts,
        resolver: Arc<dyn Resolve>,
        roots: RootCertStore,
    ) -> MastResult<Self> {
        // Built per client: clones of a TLS config share its session resumption cache.
        let mut tls = mast_crypto::pq_tls_client_config_with_roots(roots)?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(GuardedResolver::new(policy.clone(), resolver)))
            .connect_timeout(timeouts.connect)
            .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
            .pool_idle_timeout(IDLE_TIMEOUT);
        if let Some(read) = timeouts.read {
            builder = builder.read_timeout(read);
        }
        if let Some(total) = timeouts.total {
            builder = builder.timeout(total);
        }
        Ok(Self {
            client: builder.build().map_err(|_| {
                MastError::Internal("could not initialize outbound HTTP client".into())
            })?,
            policy: Arc::new(policy),
        })
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Starts a request, refusing a prohibited IP literal before anything is sent.
    pub fn request(&self, method: Method, url: Url) -> MastResult<GuardedRequest> {
        check_url_literal(&url, &self.policy)?;
        let target = Target {
            method: method.clone(),
            origin: url.origin().ascii_serialization(),
        };
        Ok(GuardedRequest {
            request: self.client.request(method, url),
            target,
        })
    }

    pub fn get(&self, url: Url) -> MastResult<GuardedRequest> {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: Url) -> MastResult<GuardedRequest> {
        self.request(Method::POST, url)
    }
}

/// A request whose URL has passed [`check_url_literal`] and can no longer change. Wraps
/// [`RequestBuilder`] because that type gives out its unguarded client (`build_split`).
#[must_use = "a request does nothing until it is sent"]
pub struct GuardedRequest {
    request: RequestBuilder,
    target: Target,
}

/// The parts of a request that are safe to print.
struct Target {
    method: Method,
    /// Scheme, host and port, without userinfo.
    origin: String,
}

/// Paths, queries, headers and bodies can all hold secrets, such as ntfy topics, webhook
/// tokens and Credentials.
impl fmt::Debug for GuardedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedRequest")
            .field("method", &self.target.method)
            .field("origin", &self.target.origin)
            .field("rest", &"[REDACTED]")
            .finish()
    }
}

impl GuardedRequest {
    fn map(self, change: impl FnOnce(RequestBuilder) -> RequestBuilder) -> Self {
        Self {
            request: change(self.request),
            target: self.target,
        }
    }

    pub fn header<K, V>(self, name: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.map(|request| request.header(name, value))
    }

    pub fn basic_auth(self, username: &str, password: Option<&str>) -> Self {
        self.map(|request| request.basic_auth(username, password))
    }

    pub fn bearer_auth(self, token: &str) -> Self {
        self.map(|request| request.bearer_auth(token))
    }

    pub fn body(self, body: impl Into<Body>) -> Self {
        self.map(|request| request.body(body))
    }

    pub fn json<T: Serialize + ?Sized>(self, json: &T) -> Self {
        self.map(|request| request.json(json))
    }

    pub fn form<T: Serialize + ?Sized>(self, form: &T) -> Self {
        self.map(|request| request.form(form))
    }

    /// Whole-request timeout, overriding [`EgressTimeouts::total`].
    pub fn timeout(self, timeout: Duration) -> Self {
        self.map(|request| request.timeout(timeout))
    }

    /// Names are resolved and checked here. See [`blocked_error`] for refusals.
    pub async fn send(self) -> Result<Response, reqwest::Error> {
        self.request.send().await
    }
}

/// Reuses one [`EgressClient`] per canonical policy and timeouts. Clients never share
/// connections, so one opened under a permissive policy cannot serve a strict caller.
pub struct EgressClientPool {
    resolver: Arc<dyn Resolve>,
    roots: RootCertStore,
    clients: Mutex<HashMap<(EgressPolicy, EgressTimeouts), EgressClient>>,
}

impl Default for EgressClientPool {
    fn default() -> Self {
        Self::with_resolver(Arc::new(SystemResolver))
    }
}

impl fmt::Debug for EgressClientPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressClientPool").finish_non_exhaustive()
    }
}

impl EgressClientPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses another DNS source. Its answers are still checked by [`GuardedResolver`].
    pub fn with_resolver(resolver: Arc<dyn Resolve>) -> Self {
        Self {
            resolver,
            roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
            clients: Mutex::default(),
        }
    }

    /// Trusts `roots`, such as a test server's own certificate, instead of the public web
    /// PKI. The egress policy applies all the same.
    #[cfg(feature = "test-support")]
    pub fn with_roots(mut self, roots: RootCertStore) -> Self {
        self.roots = roots;
        self.clients = Mutex::default();
        self
    }

    pub fn client(
        &self,
        policy: &EgressPolicy,
        timeouts: EgressTimeouts,
    ) -> MastResult<EgressClient> {
        let key = (policy.canonical(), timeouts);
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let client = EgressClient::build(
            key.0.clone(),
            timeouts,
            self.resolver.clone(),
            self.roots.clone(),
        )?;
        if clients.len() >= MAX_CLIENTS {
            // Requests in flight hold their own handle; only idle connections are lost.
            clients.clear();
        }
        clients.insert(key, client.clone());
        Ok(client)
    }
}

/// The policy refusal behind a failed send, if that is why it failed. Lets callers tell an
/// Admin to adjust the policy instead of reporting a network fault.
pub fn blocked_error(error: &reqwest::Error) -> Option<MastError> {
    let mut source = error.source();
    while let Some(cause) = source {
        match cause.downcast_ref::<MastError>() {
            Some(MastError::EgressForbidden(reason)) => {
                return Some(MastError::EgressForbidden(reason.clone()));
            }
            Some(MastError::Forbidden(reason)) => {
                return Some(MastError::Forbidden(reason.clone()));
            }
            _ => {}
        }
        source = cause.source();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_a_request_holds_no_secrets() {
        let client = EgressClientPool::new()
            .client(&EgressPolicy::default(), EgressTimeouts::default())
            .unwrap();
        let url =
            "https://user:url-password@hooks.example.test:8443/path-secret?token=query-secret";
        let request = client
            .post(url.parse().unwrap())
            .unwrap()
            .header("x-api-key", "header-secret")
            .bearer_auth("bearer-secret")
            .body("body-secret");
        let printed = format!("{request:?} {request:#?}");
        for secret in ["secret", "password", "user", "x-api-key", "token"] {
            assert!(!printed.contains(secret), "{secret}: {printed}");
        }
        for shown in ["POST", "https://hooks.example.test:8443", "[REDACTED]"] {
            assert!(printed.contains(shown), "{shown}: {printed}");
        }
    }
}
