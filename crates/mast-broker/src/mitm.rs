use std::{
    collections::HashMap,
    convert::Infallible,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header, uri::Authority};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, upgrade::Upgraded};
use hyper_util::rt::{TokioIo, TokioTimer};
use mast_access::agent::{VerifiedAgent, grant_is_effective};
use mast_core::{audit::ProxiedRequest, *};
use mast_store::Store;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
    sign::CertifiedKey,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::{
    access::Access,
    credentials::now_ms,
    http_proxy::{
        BrokerHttpRequest, BrokerHttpStreamResponse, HttpBroker, HttpServiceConfig, MAX_HTTP_BODY,
        ProxyBody, prepare_passthrough_http, proxied_request,
    },
    ssrf::{EgressPolicy, canonicalize_request_path, validate_outbound_url},
};

const MAX_CACHED_LEAVES: usize = 128;
const LEAF_CACHE_TTL: Duration = Duration::from_secs(3600);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Minimum upper bound on one HTTP/1.1 connection. Idle and half-sent requests are cut off
/// much sooner by `header_read_timeout`; this scales with the broker's upstream timeout.
const MIN_CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);
const ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
type ProxyResponse = Response<ProxyBody>;

/// An in-memory signer and bounded leaf cache backed by an optional persistent Root CA.
pub struct MitmCa {
    certificate: Certificate,
    private_key: KeyPair,
    pem: String,
    leaves: RwLock<HashMap<String, CachedLeaf>>,
}

struct CachedLeaf {
    minted_at: Instant,
    key: Arc<CertifiedKey>,
}

impl CachedLeaf {
    fn active_key(&self) -> Option<Arc<CertifiedKey>> {
        (self.minted_at.elapsed() < LEAF_CACHE_TTL).then(|| self.key.clone())
    }
}

impl MitmCa {
    pub fn generate() -> MastResult<Self> {
        let private_key = KeyPair::generate().map_err(ca_error)?;
        Self::from_key(private_key)
    }

    fn from_key(private_key: KeyPair) -> MastResult<Self> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "MAST Proxy Root CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&private_key).map_err(ca_error)?;
        Ok(Self {
            pem: certificate.pem(),
            certificate,
            private_key,
            leaves: RwLock::new(HashMap::new()),
        })
    }

    pub fn load_or_generate(cert_path: &Path, key_path: &Path) -> MastResult<Self> {
        let cert_exists = ca_file_exists(cert_path)?;
        let key_exists = ca_file_exists(key_path)?;
        match (cert_exists, key_exists) {
            (true, true) => {
                let mut key = File::open(key_path).map_err(ca_io_error)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if key.metadata().map_err(ca_io_error)?.permissions().mode() & 0o077 != 0 {
                        return Err(MastError::Crypto(
                            "proxy CA key permissions are too broad".into(),
                        ));
                    }
                }
                let mut key_pem = Zeroizing::new(String::new());
                key.read_to_string(&mut key_pem).map_err(ca_io_error)?;
                let mut ca = Self::from_key(KeyPair::from_pem(&key_pem).map_err(ca_error)?)?;
                let pem = fs::read_to_string(cert_path).map_err(ca_io_error)?;
                // rcgen 0.13 gates X.509 import behind an optional feature. The
                // broker can reconstruct its own issuer from the fixed CA profile
                // and check the persisted certificate's subject and public key.
                let mut persisted = rustls::RootCertStore::empty();
                persisted
                    .add(CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| invalid_ca())?)
                    .map_err(|_| invalid_ca())?;
                let mut reconstructed = rustls::RootCertStore::empty();
                reconstructed
                    .add(ca.certificate.der().clone())
                    .map_err(|_| invalid_ca())?;
                if persisted.roots != reconstructed.roots {
                    return Err(invalid_ca());
                }
                ca.pem = pem;
                Ok(ca)
            }
            (false, false) => {
                let ca = Self::generate()?;
                let key_pem = Zeroizing::new(ca.private_key.serialize_pem());
                publish_ca_file(key_path, key_pem.as_bytes(), 0o600)?;
                publish_ca_file(cert_path, ca.pem.as_bytes(), 0o644)?;
                Ok(ca)
            }
            _ => Err(MastError::Crypto(
                "proxy CA certificate and key must both exist".into(),
            )),
        }
    }

    pub fn cert_pem(&self) -> &str {
        &self.pem
    }

    fn leaf(&self, host: &str) -> MastResult<Arc<CertifiedKey>> {
        let lock_error = |_| MastError::Internal("proxy CA cache unavailable".into());
        if let Some(key) = self
            .leaves
            .read()
            .map_err(lock_error)?
            .get(host)
            .and_then(CachedLeaf::active_key)
        {
            return Ok(key);
        }
        let mut leaves = self
            .leaves
            .write()
            .map_err(|_| MastError::Internal("proxy CA cache unavailable".into()))?;
        if let Some(key) = leaves.get(host).and_then(CachedLeaf::active_key) {
            return Ok(key);
        }
        let private = KeyPair::generate().map_err(ca_error)?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(ca_error)?;
        // Required by strict X.509 validators (e.g. Python 3.13+ VERIFY_X509_STRICT).
        params.use_authority_key_identifier_extension = true;
        let unix_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| MastError::Crypto("proxy certificate clock unavailable".into()))?;
        let unix_epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = unix_epoch + unix_now.saturating_sub(Duration::from_secs(300));
        params.not_after = unix_epoch + unix_now + LEAF_CACHE_TTL + Duration::from_secs(600);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = params
            .signed_by(&private, &self.certificate, &self.private_key)
            .map_err(ca_error)?;
        let key_der = Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            private.serialize_der(),
        )));
        let signing_key = aws_lc_rs::sign::any_supported_type(&key_der)
            .map_err(|_| MastError::Crypto("proxy TLS signing key unavailable".into()))?;
        let key = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key));
        if leaves.len() >= MAX_CACHED_LEAVES
            && let Some(old_host) = leaves
                .iter()
                .min_by_key(|(_, leaf)| leaf.minted_at)
                .map(|(host, _)| host.clone())
        {
            leaves.remove(&old_host);
        }
        leaves.insert(
            host.to_owned(),
            CachedLeaf {
                minted_at: Instant::now(),
                key: key.clone(),
            },
        );
        Ok(key)
    }

    fn tls_acceptor(&self, host: &str) -> MastResult<TlsAcceptor> {
        let provider = aws_lc_rs::default_provider();
        if !provider
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
        {
            return Err(MastError::Crypto(
                "proxy TLS provider lacks X25519MLKEM768".into(),
            ));
        }
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| MastError::Crypto("proxy TLS configuration failed".into()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                self.leaf(host)?,
            )));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

fn ca_error(_: rcgen::Error) -> MastError {
    MastError::Crypto("proxy certificate operation failed".into())
}

fn invalid_ca() -> MastError {
    MastError::Crypto("invalid or mismatched proxy CA certificate".into())
}

fn ca_io_error(_: io::Error) -> MastError {
    MastError::Crypto("proxy CA file operation failed".into())
}

fn ca_file_exists(path: &Path) -> MastResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(invalid_ca()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ca_io_error(error)),
    }
}

fn publish_ca_file(path: &Path, contents: &[u8], mode: u32) -> MastResult<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dirs = DirBuilder::new();
    dirs.recursive(true);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        dirs.mode(0o700);
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    dirs.create(parent).map_err(ca_io_error)?;
    let temporary = parent.join(format!(".mast-ca-{:032x}.tmp", rand::random::<u128>()));
    let mut file = options.open(&temporary).map_err(ca_io_error)?;
    // Publish atomically without replacing another process's CA.
    let result = (|| {
        file.write_all(contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()
    })();
    drop(file);
    let result = result.and_then(|()| fs::hard_link(&temporary, path));
    let cleanup = fs::remove_file(&temporary);
    result.and(cleanup).map_err(ca_io_error)
}

pub struct MitmProxyServer<S> {
    broker: Arc<HttpBroker<S>>,
    ca: Arc<MitmCa>,
    passthrough_egress: EgressPolicy,
}

impl<S: Store + 'static> MitmProxyServer<S> {
    pub fn new(broker: Arc<HttpBroker<S>>, ca: Arc<MitmCa>) -> Self {
        Self {
            broker,
            ca,
            passthrough_egress: EgressPolicy::default(),
        }
    }

    /// Override egress restrictions for unmatched destinations on this listener.
    pub fn with_passthrough_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.passthrough_egress = policy;
        self
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let capacity = Arc::new(Semaphore::new(128));
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = clients.join_next(), if !clients.is_empty() => {}
                incoming = listener.accept() => {
                    let stream = match incoming {
                        Ok((stream, _)) => stream,
                        // Aborted handshakes and fd exhaustion pass; keep listening.
                        Err(error) => {
                            tracing::warn!(%error, "proxy accept failed");
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    if let Ok(permit) = capacity.clone().try_acquire_owned() {
                        let server = self.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            server.serve_connection(stream).await;
                        });
                    }
                }
            }
        }
    }

    fn connection_timeout(&self) -> Duration {
        self.broker
            .upstream_timeout()
            .saturating_mul(2)
            .max(MIN_CONNECTION_TIMEOUT)
    }

    async fn serve_connection(self: Arc<Self>, stream: TcpStream) {
        // Drive HTTP and the upgraded tunnel in the same task so the connection
        // limit and listener cancellation cover both phases.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let sender = Arc::new(std::sync::Mutex::new(Some(sender)));
        let service = service_fn(|req| {
            let server = self.clone();
            let sender = sender.clone();
            async move {
                if req.method() != Method::CONNECT {
                    return Ok::<_, Infallible>(
                        server
                            .plain_request(req)
                            .await
                            .unwrap_or_else(ProxyFailure::reply),
                    );
                }
                let response = match server.prepare_connect(req).await {
                    Ok(tunnel) => {
                        let handed_off = sender
                            .lock()
                            .ok()
                            .and_then(|mut sender| sender.take())
                            .is_some_and(|sender| sender.send(tunnel).is_ok());
                        if handed_off {
                            response(StatusCode::OK)
                        } else {
                            response(StatusCode::SERVICE_UNAVAILABLE)
                        }
                    }
                    Err(error) => error.reply(),
                };
                Ok::<_, Infallible>(response)
            }
        });
        let result = timeout(
            self.connection_timeout(),
            connection_builder()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades(),
        )
        .await;
        drop(sender);
        if matches!(result, Ok(Ok(())))
            && let Ok(tunnel) = receiver.await
        {
            self.serve_tunnel(tunnel).await;
        }
    }

    async fn prepare_connect(&self, mut req: Request<Incoming>) -> Result<Tunnel, ProxyFailure> {
        if req.version() != http::Version::HTTP_11 {
            return Err(StatusCode::METHOD_NOT_ALLOWED.into());
        }
        if req.uri().scheme().is_some()
            || req.uri().path_and_query().is_some()
            || req.headers().contains_key(header::TRANSFER_ENCODING)
            || req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|length| length != "0")
        {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let authority = req
            .uri()
            .authority()
            .cloned()
            .filter(|authority| authority.port_u16().is_some_and(|port| port != 0))
            .ok_or(StatusCode::BAD_REQUEST)?;
        let host = normalized_host(&authority).ok_or(StatusCode::BAD_REQUEST)?;
        let login = take_proxy_login(req.headers_mut())?;
        let (verified, vault) = self.proxy_context(&login, now_ms()).await?;
        let route = if self.match_service(&vault, &host, None).await?.is_some() {
            TunnelRoute::Mitm {
                tls: self.ca.tls_acceptor(&host)?,
                login,
                vault_id: vault.id,
                host,
                authority,
            }
        } else {
            self.check_passthrough(&verified.agent, &vault, now_ms(), "CONNECT host unmatched")
                .await?;
            let url = url::Url::parse(&format!("https://{authority}/"))
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let addresses = validate_outbound_url(&url, &self.passthrough_egress).await?;
            let token_attr = verified.token_attribution();
            self.audit_passthrough(
                &verified.agent,
                Some(&token_attr),
                &vault,
                &ProxiedRequest::tunnel(),
            )
            .await?;
            let upstream = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addresses.as_slice()))
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            TunnelRoute::Passthrough(upstream)
        };
        Ok(Tunnel {
            upgrade: hyper::upgrade::on(&mut req),
            route,
        })
    }

    async fn proxy_context(
        &self,
        login: &str,
        now_ms: i64,
    ) -> Result<(VerifiedAgent, Vault), ProxyFailure> {
        let (token, slug) = split_login(login).ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        let verified = self
            .authenticate(token, now_ms)
            .await
            .map_err(status_for_authentication)?;
        let vault = match self
            .broker
            .store
            .get_vault_by_owner_slug(&verified.agent.owner_user_id, slug)
            .await?
        {
            Some(vault) => vault,
            None => self
                .broker
                .store
                .find_unique_vault_by_slug(slug)
                .await?
                .ok_or(StatusCode::FORBIDDEN)?,
        };
        Ok((verified, vault))
    }

    async fn audit_passthrough(
        &self,
        agent: &Agent,
        token: Option<&AgentTokenAttribution>,
        vault: &Vault,
        request: &ProxiedRequest,
    ) -> MastResult<()> {
        self.broker
            .store
            .append_audit_event(
                AuditRecord::HttpProxyPassedThrough {
                    agent: &agent.id,
                    token,
                    vault,
                    request,
                }
                .at(now_ms()),
            )
            .await?;
        Ok(())
    }

    async fn authenticate(&self, token: &str, now_ms: i64) -> MastResult<VerifiedAgent> {
        let store = &*self.broker.store;
        let verified = mast_access::agent::verify_token(store, token, now_ms)
            .await?
            .map_err(|_| MastError::Unauthorized("invalid proxy authentication".into()))?;
        // Only tells Users which tokens are in use, so traffic does not depend on it.
        if let Err(error) = store
            .touch_agent_token_last_used(&verified.token_id, now_ms)
            .await
        {
            tracing::warn!(%error, "cannot update when an Agent token was last used");
        }
        Ok(verified)
    }

    async fn match_service(
        &self,
        vault: &Vault,
        host: &str,
        path: Option<&str>,
    ) -> MastResult<Option<Service>> {
        let mut selected: Option<((u8, usize), Service)> = None;
        // Reset ambiguity if a more specific Service appears later in the list.
        // Exact host (2) beats wildcard host (1); ties break by longest literal path_prefix.
        let mut ambiguous = false;
        for service in self.broker.store.list_services_for_vault(&vault.id).await? {
            if service.service_kind != ServiceKind::HttpUpstream {
                continue;
            }
            let config = HttpServiceConfig::from_service(&service)?;
            let Some(host_specificity) = config.host_match_specificity(host) else {
                continue;
            };
            let Some(path) = path else {
                return Ok(Some(service));
            };
            let Some(length) = config.path_match_length(path) else {
                continue;
            };
            let rank = (host_specificity, length);
            match &selected {
                Some((best, _)) if *best > rank => {}
                Some((best, _)) if *best == rank => ambiguous = true,
                _ => {
                    selected = Some((rank, service));
                    ambiguous = false;
                }
            }
        }
        if ambiguous {
            return Err(MastError::Forbidden("ambiguous HTTP Service route".into()));
        }
        Ok(selected.map(|(_, service)| service))
    }

    async fn serve_tunnel(&self, tunnel: Tunnel) {
        let Ok(Ok(upgraded)) = timeout(HANDSHAKE_TIMEOUT, tunnel.upgrade).await else {
            return;
        };
        let mut io = TokioIo::<Upgraded>::new(upgraded);
        let (tls, login, vault_id, host, authority) = match tunnel.route {
            TunnelRoute::Passthrough(mut upstream) => {
                let _ = tokio::io::copy_bidirectional(&mut io, &mut upstream).await;
                return;
            }
            TunnelRoute::Mitm {
                tls,
                login,
                vault_id,
                host,
                authority,
            } => (tls, login, vault_id, host, authority),
        };
        let Ok(Ok(stream)) = timeout(HANDSHAKE_TIMEOUT, tls.accept(io)).await else {
            return;
        };
        if stream
            .get_ref()
            .1
            .server_name()
            .is_some_and(|sni| !sni.trim_end_matches('.').eq_ignore_ascii_case(&host))
        {
            return;
        }
        let service = service_fn(|req| async {
            Ok::<_, Infallible>(
                self.inner_request(req, &host, &authority, &login, &vault_id)
                    .await
                    .unwrap_or_else(ProxyFailure::reply),
            )
        });
        let _ = timeout(
            self.connection_timeout(),
            connection_builder().serve_connection(TokioIo::new(stream), service),
        )
        .await;
    }

    async fn inner_request(
        &self,
        req: Request<Incoming>,
        host: &str,
        authority: &Authority,
        login: &str,
        vault_id: &VaultId,
    ) -> Result<ProxyResponse, ProxyFailure> {
        let apparent_authority = inner_authority(req.headers()).ok_or(StatusCode::BAD_REQUEST)?;
        if req.uri().scheme().is_some()
            || req.uri().authority().is_some()
            || normalized_host(&apparent_authority).as_deref() != Some(host)
            || apparent_authority.port_u16().unwrap_or(443) != authority.port_u16().unwrap_or(443)
        {
            return Err(StatusCode::FORBIDDEN.into());
        }
        let (method, raw_path) = (req.method().clone(), req.uri().path().to_owned());
        let route = || async {
            let mut access = self.route(login, host, &method, &raw_path).await?;
            if &access.vault.id != vault_id {
                return Err(StatusCode::FORBIDDEN.into());
            }
            let service = access.service.take().ok_or(StatusCode::FORBIDDEN)?;
            Ok::<_, ProxyFailure>((access, service))
        };
        route().await?;
        let (parts, body) = req.into_parts();
        let body = request_body(body).await?;
        let (access, service) = route().await?;
        self.forward_service(parts, body, access, service, host)
            .await
    }

    async fn plain_request(
        &self,
        mut req: Request<Incoming>,
    ) -> Result<ProxyResponse, ProxyFailure> {
        if req.uri().scheme_str() != Some("http") || req.method() == Method::TRACE {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let authority = req.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
        let host = normalized_host(authority).ok_or(StatusCode::BAD_REQUEST)?;
        let login = take_proxy_login(req.headers_mut())?;
        let (method, raw_path) = (req.method().clone(), req.uri().path().to_owned());
        let route = || async {
            let access = self.route(&login, &host, &method, &raw_path).await?;
            if access.service.is_none() {
                self.check_passthrough(
                    &access.agent,
                    &access.vault,
                    access.now_ms,
                    "HTTP host unmatched",
                )
                .await?;
            }
            Ok::<_, ProxyFailure>(access)
        };
        route().await?;
        let (parts, body) = req.into_parts();
        let body = request_body(body).await?;
        let mut access = route().await?;
        if let Some(service) = access.service.take() {
            return self
                .forward_service(parts, body, access, service, &host)
                .await;
        }
        let RequestAccess {
            agent,
            token,
            vault,
            path,
            ..
        } = access;
        let mut url =
            url::Url::parse(&parts.uri.to_string()).map_err(|_| StatusCode::BAD_REQUEST)?;
        url.set_path(&path);
        let prepared = prepare_passthrough_http(
            url,
            parts.method,
            parts.headers,
            body,
            &self.passthrough_egress,
            self.broker.upstream_timeout(),
        )
        .await?;
        let mut request = ProxiedRequest::new(method.as_str(), &path);
        request.redact_authority(&raw_path);
        self.audit_passthrough(&agent, Some(&token), &vault, &request)
            .await?;
        Ok(broker_reply(prepared.send_stream().await?))
    }

    /// Authenticates `login` and finds the Service for this request, as of now.
    ///
    /// Callers check this twice: before reading the body, so that nobody else can make the
    /// proxy buffer one, and again after. A client can take 30 seconds to send it, and must
    /// still have access when the request is forwarded.
    async fn route(
        &self,
        login: &str,
        host: &str,
        method: &Method,
        raw_path: &str,
    ) -> Result<RequestAccess, ProxyFailure> {
        let now_ms = now_ms();
        let (verified, vault) = self.proxy_context(login, now_ms).await?;
        let token = verified.token_attribution();
        let agent = verified.agent;
        let path = canonicalize_request_path(raw_path)?;
        let service = self.match_service(&vault, host, Some(&path)).await?;
        if let Some(service) = service.as_ref().filter(|service| !service.enabled) {
            let access = Access {
                agent: &agent,
                token: Some(&token),
                vault: &vault,
                service,
                now_ms,
            };
            self.broker
                .store
                .append_audit_event(
                    AuditRecord::HttpProxyServiceDisabled {
                        target: access.target(),
                        request: &proxied_request(service, method, raw_path),
                    }
                    .at(now_ms),
                )
                .await?;
            return Err(ProxyFailure::forbidden(
                "service_disabled",
                "Service is disabled",
            ));
        }
        Ok(RequestAccess {
            agent,
            token,
            vault,
            service,
            path,
            now_ms,
        })
    }

    async fn forward_service(
        &self,
        parts: http::request::Parts,
        body: Bytes,
        access: RequestAccess,
        service: Service,
        host: &str,
    ) -> Result<ProxyResponse, ProxyFailure> {
        let reply = self
            .broker
            .broker_request_stream(
                BrokerHttpRequest {
                    agent_id: access.agent.id,
                    agent_token: Some(access.token),
                    service_id: service.id,
                    method: parts.method,
                    raw_path: parts.uri.path().into(),
                    query: parts.uri.query().map(str::to_owned),
                    headers: parts.headers,
                    body,
                    now_ms: access.now_ms,
                },
                Some(host),
            )
            .await?;
        Ok(broker_reply(reply))
    }

    /// Passthrough requires `unmatched_host_policy = passthrough`, Vault ownership, AND
    /// at least one effective Grant for this Agent in the Vault so ungranted Agents owned by
    /// the same User cannot hijack open public egress.
    async fn check_passthrough(
        &self,
        agent: &Agent,
        vault: &Vault,
        now_ms: i64,
        message: &'static str,
    ) -> Result<(), ProxyFailure> {
        if vault.unmatched_host_policy != UnmatchedHostPolicy::Passthrough
            || agent.owner_user_id != vault.owner_user_id
        {
            return Err(ProxyFailure::forbidden("forbidden", message));
        }
        let grants = self
            .broker
            .store
            .list_grants_for_user(
                &vault.owner_user_id,
                &mast_store::GrantListFilter {
                    agent_id: Some(agent.id.clone()),
                    service_id: None,
                    vault_id: Some(vault.id.clone()),
                },
            )
            .await?;
        let store = &*self.broker.store;
        for grant in &grants {
            let Some(service) = store.get_service_by_id(&grant.service_id).await? else {
                continue;
            };
            if grant_is_effective(store, grant, agent, vault, &service, now_ms).await? {
                return Ok(());
            }
        }
        Err(ProxyFailure::forbidden("forbidden", message))
    }
}

/// Who sent a request, and the enabled Service it is for, if any.
struct RequestAccess {
    agent: Agent,
    token: AgentTokenAttribution,
    vault: Vault,
    service: Option<Service>,
    /// Canonical form of the request path.
    path: String,
    now_ms: i64,
}

async fn request_body(body: Incoming) -> Result<Bytes, ProxyFailure> {
    Ok(timeout(
        Duration::from_secs(30),
        Limited::new(body, MAX_HTTP_BODY).collect(),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
    .to_bytes())
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn broker_reply(mut response: BrokerHttpStreamResponse) -> ProxyResponse {
    let mut reply = Response::new(response.body);
    *reply.status_mut() = response.status;
    response.headers.remove("x-mast-proxy-error");
    *reply.headers_mut() = response.headers;
    reply
}

struct Tunnel {
    upgrade: hyper::upgrade::OnUpgrade,
    route: TunnelRoute,
}

enum TunnelRoute {
    Passthrough(TcpStream),
    Mitm {
        authority: Authority,
        host: String,
        login: Zeroizing<String>,
        vault_id: VaultId,
        tls: TlsAcceptor,
    },
}

fn connection_builder() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .max_buf_size(32 * 1024);
    builder
}

fn normalized_host(authority: &Authority) -> Option<String> {
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host();
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match ServerName::try_from(host.as_str()).ok()? {
        ServerName::DnsName(_) => Some(host),
        _ => None,
    }
}

fn inner_authority(headers: &HeaderMap) -> Option<Authority> {
    let mut host = headers.get_all(header::HOST).iter();
    let authority = host.next()?.to_str().ok()?.parse().ok()?;
    host.next().is_none().then_some(authority)
}

fn take_proxy_login(headers: &mut HeaderMap) -> Result<Zeroizing<String>, StatusCode> {
    if headers.get_all(header::PROXY_AUTHORIZATION).iter().count() != 1 {
        return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    }
    headers
        .remove(header::PROXY_AUTHORIZATION)
        .and_then(|value| parse_proxy_login(&value))
        .ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
}

fn parse_proxy_login(header: &HeaderValue) -> Option<Zeroizing<String>> {
    let (scheme, encoded) = header.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > 1024 {
        return None;
    }
    let mut decoded = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    std::str::from_utf8(&decoded).ok()?;
    String::from_utf8(std::mem::take(&mut *decoded))
        .ok()
        .map(Zeroizing::new)
}

fn split_login(login: &str) -> Option<(&str, &str)> {
    let (token, slug) = login.split_once(':')?;
    (!slug.is_empty() && !slug.contains(':')).then_some((token, slug))
}

fn response(status: StatusCode) -> ProxyResponse {
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = status;
    if matches!(
        status,
        StatusCode::FORBIDDEN
            | StatusCode::PROXY_AUTHENTICATION_REQUIRED
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED
    ) {
        response
            .headers_mut()
            .insert("x-mast-proxy-error", HeaderValue::from_static("true"));
    }
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"MAST\""),
        );
    }
    response
}

struct ProxyFailure {
    status: StatusCode,
    detail: Option<(&'static str, &'static str)>,
}

impl ProxyFailure {
    fn forbidden(code: &'static str, message: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            detail: Some((code, message)),
        }
    }

    fn reply(self) -> ProxyResponse {
        let mut reply = response(self.status);
        if let Some((code, message)) = self.detail {
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            *reply.body_mut() = full_body(Bytes::from(
                serde_json::json!({"error": {"code": code, "message": message}}).to_string(),
            ));
        }
        reply
    }
}

impl From<StatusCode> for ProxyFailure {
    fn from(status: StatusCode) -> Self {
        Self {
            status,
            detail: None,
        }
    }
}

impl From<MastError> for ProxyFailure {
    fn from(error: MastError) -> Self {
        status_for_error(error).into()
    }
}

fn status_for_error(error: MastError) -> StatusCode {
    match error {
        MastError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        MastError::Forbidden(_)
        | MastError::ServiceDisabled(_)
        | MastError::EgressForbidden(_)
        | MastError::NotFound(_)
        | MastError::Conflict(_) => StatusCode::FORBIDDEN,
        MastError::Validation(_) => StatusCode::UNPROCESSABLE_ENTITY,
        MastError::VaultLocked(_) => StatusCode::LOCKED,
        MastError::Upstream(_) | MastError::UpstreamAuth(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn status_for_authentication(error: MastError) -> StatusCode {
    match error {
        MastError::Unauthorized(_) => StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        error => status_for_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mitm_leaf_cert_embeds_authority_key_identifier() {
        let ca = MitmCa::generate().unwrap();
        let leaf = ca.leaf("api.example.test").unwrap();
        // X.509 Authority Key Identifier OID 2.5.29.35 (required by Python 3.13+ VERIFY_X509_STRICT).
        let aki_oid = [0x06u8, 0x03, 0x55, 0x1d, 0x23];
        let cert_der = leaf.cert[0].as_ref();
        assert!(
            cert_der.windows(aki_oid.len()).any(|w| w == aki_oid),
            "generated MITM leaf certificate is missing Authority Key Identifier extension"
        );
    }
}
