use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header, uri::Authority};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, upgrade::Upgraded};
use hyper_util::rt::{TokioIo, TokioTimer};
use mast_core::*;
use mast_crypto::{parse_agent_token_prefix, verify_agent_token};
use mast_store::Store;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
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
    http_proxy::{BrokerHttpRequest, HttpBroker, HttpServiceConfig, MAX_HTTP_BODY},
};

const MAX_CACHED_LEAVES: usize = 128;
const LEAF_CACHE_TTL: Duration = Duration::from_secs(3600);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
type ProxyResponse = Response<Full<Bytes>>;

/// The Root CA and its bounded leaf cache live in memory. The caller distributes
/// only the public PEM and retains this instance for the listener's lifetime.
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

pub struct MitmProxyServer<S> {
    broker: Arc<HttpBroker<S>>,
    ca: Arc<MitmCa>,
}

impl<S: Store + 'static> MitmProxyServer<S> {
    pub fn new(broker: Arc<HttpBroker<S>>, ca: Arc<MitmCa>) -> Self {
        Self { broker, ca }
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let capacity = Arc::new(Semaphore::new(128));
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = clients.join_next(), if !clients.is_empty() => {}
                incoming = listener.accept() => {
                    let (stream, _) = incoming?;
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

    async fn serve_connection(self: Arc<Self>, stream: TcpStream) {
        // Drive HTTP and the upgraded tunnel in the same task so the connection
        // limit and listener cancellation cover both phases.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let sender = Arc::new(std::sync::Mutex::new(Some(sender)));
        let service = service_fn(|req| {
            let server = self.clone();
            let sender = sender.clone();
            async move {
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
                    Err(status) => response(status),
                };
                Ok::<_, Infallible>(response)
            }
        });
        let result = timeout(
            HANDSHAKE_TIMEOUT,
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

    async fn prepare_connect(&self, mut req: Request<Incoming>) -> Result<Tunnel, StatusCode> {
        if req.method() != Method::CONNECT || req.version() != http::Version::HTTP_11 {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if req.uri().scheme().is_some()
            || req.uri().path_and_query().is_some()
            || req.headers().contains_key(header::TRANSFER_ENCODING)
            || req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|length| length != "0")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let authority = req
            .uri()
            .authority()
            .cloned()
            .filter(|authority| authority.port_u16().is_some_and(|port| port != 0))
            .ok_or(StatusCode::BAD_REQUEST)?;
        let host = normalized_host(&authority).ok_or(StatusCode::BAD_REQUEST)?;
        if req
            .headers()
            .get_all(header::PROXY_AUTHORIZATION)
            .iter()
            .count()
            != 1
        {
            return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        let proxy_auth = req
            .headers_mut()
            .remove(header::PROXY_AUTHORIZATION)
            .ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        let login =
            parse_proxy_login(&proxy_auth).ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        let (token, slug) = split_login(&login).ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        let agent = self
            .authenticate(token, now_ms())
            .await
            .map_err(status_for_authentication)?;
        let vault = match self
            .broker
            .store
            .get_vault_by_owner_slug(&agent.owner_user_id, slug)
            .await
            .map_err(|_| StatusCode::FORBIDDEN)?
        {
            Some(vault) => vault,
            None => self
                .broker
                .store
                .find_unique_vault_by_slug(slug)
                .await
                .map_err(|_| StatusCode::FORBIDDEN)?
                .ok_or(StatusCode::FORBIDDEN)?,
        };
        let service_id = self
            .match_service(&agent, &vault, &host, now_ms())
            .await
            .map_err(status_for_error)?;
        let tls = self.ca.tls_acceptor(&host).map_err(status_for_error)?;
        Ok(Tunnel {
            upgrade: hyper::upgrade::on(&mut req),
            authority,
            host,
            login,
            service_id,
            tls,
        })
    }

    async fn authenticate(&self, token: &str, now_ms: i64) -> MastResult<Agent> {
        let unauthorized = || MastError::Unauthorized("invalid proxy authentication".into());
        let prefix = parse_agent_token_prefix(token).ok_or_else(unauthorized)?;
        let row = self
            .broker
            .store
            .get_agent_token_by_prefix(&prefix)
            .await?
            .ok_or_else(unauthorized)?;
        if !verify_agent_token(token, &row.token_hash)
            || row.revoked_at.is_some()
            || row.expires_at.is_some_and(|expiry| expiry <= now_ms)
        {
            return Err(unauthorized());
        }
        self.broker
            .store
            .get_agent_by_id(&row.agent_id)
            .await?
            .filter(|agent| agent.disabled_at.is_none())
            .ok_or_else(unauthorized)
    }

    async fn match_service(
        &self,
        agent: &Agent,
        vault: &Vault,
        host: &str,
        now_ms: i64,
    ) -> MastResult<ServiceId> {
        let denied = || MastError::Forbidden("CONNECT host unavailable".into());
        let mut matched = None;
        for service in self.broker.store.list_services_for_vault(&vault.id).await? {
            if service.service_kind != ServiceKind::HttpUpstream
                || !service.enabled
                || !HttpServiceConfig::from_service(&service)
                    .is_ok_and(|config| config.matches_host(host))
            {
                continue;
            }
            let access = Access {
                agent,
                vault,
                service: &service,
                now_ms,
            };
            match access.grant(&*self.broker.store, None).await {
                Ok(_) if matched.is_some() => return Err(denied()),
                Ok(_) => matched = Some(service.id),
                Err(MastError::Forbidden(_)) => {}
                Err(error) => return Err(error),
            }
        }
        matched.ok_or_else(denied)
    }

    async fn serve_tunnel(&self, tunnel: Tunnel) {
        let Ok(Ok(upgraded)) = timeout(HANDSHAKE_TIMEOUT, tunnel.upgrade).await else {
            return;
        };
        let io = TokioIo::<Upgraded>::new(upgraded);
        let Ok(Ok(stream)) = timeout(HANDSHAKE_TIMEOUT, tunnel.tls.accept(io)).await else {
            return;
        };
        if stream
            .get_ref()
            .1
            .server_name()
            .is_some_and(|sni| !sni.trim_end_matches('.').eq_ignore_ascii_case(&tunnel.host))
        {
            return;
        }
        let service = service_fn(|req| async {
            Ok::<_, Infallible>(
                match self
                    .inner_request(
                        req,
                        &tunnel.host,
                        &tunnel.authority,
                        &tunnel.login,
                        &tunnel.service_id,
                    )
                    .await
                {
                    Ok(reply) => reply,
                    Err(status) => response(status),
                },
            )
        });
        let _ = timeout(
            Duration::from_secs(300),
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
        service_id: &ServiceId,
    ) -> Result<ProxyResponse, StatusCode> {
        let (parts, body) = req.into_parts();
        let apparent_authority = inner_authority(&parts.headers).ok_or(StatusCode::BAD_REQUEST)?;
        if parts.uri.scheme().is_some()
            || parts.uri.authority().is_some()
            || normalized_host(&apparent_authority).as_deref() != Some(host)
            || apparent_authority.port_u16().unwrap_or(443) != authority.port_u16().unwrap_or(443)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let now_ms = now_ms();
        let (token, _) = split_login(login).ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        let agent = self
            .authenticate(token, now_ms)
            .await
            .map_err(status_for_authentication)?;
        let body = timeout(
            Duration::from_secs(30),
            Limited::new(body, MAX_HTTP_BODY).collect(),
        )
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
        .to_bytes();
        let response = self
            .broker
            .broker_request(
                BrokerHttpRequest {
                    agent_id: agent.id,
                    service_id: service_id.clone(),
                    method: parts.method,
                    raw_path: parts.uri.path().into(),
                    query: parts.uri.query().map(str::to_owned),
                    headers: parts.headers,
                    body,
                    now_ms,
                },
                Some(host),
            )
            .await
            .map_err(status_for_error)?;
        let mut reply = Response::new(Full::new(response.body));
        *reply.status_mut() = response.status;
        *reply.headers_mut() = response.headers;
        Ok(reply)
    }
}

struct Tunnel {
    upgrade: hyper::upgrade::OnUpgrade,
    authority: Authority,
    host: String,
    login: Zeroizing<String>,
    service_id: ServiceId,
    tls: TlsAcceptor,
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
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"MAST\""),
        );
    }
    response
}

fn status_for_error(error: MastError) -> StatusCode {
    match error {
        MastError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        MastError::Forbidden(_) | MastError::NotFound(_) | MastError::Conflict(_) => {
            StatusCode::FORBIDDEN
        }
        MastError::Validation(_) => StatusCode::UNPROCESSABLE_ENTITY,
        MastError::VaultLocked(_) => StatusCode::LOCKED,
        MastError::Upstream(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn status_for_authentication(error: MastError) -> StatusCode {
    match error {
        MastError::Unauthorized(_) => StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        error => status_for_error(error),
    }
}
