use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use mast_core::{MastError, MastResult};
use url::{Host, Url};

/// Canonicalize an origin-form path. Reject encodings that can change path
/// boundaries after a second decode, including encoded percent signs.
pub fn canonicalize_request_path(raw_path: &str) -> MastResult<String> {
    let invalid = || MastError::Validation("unsafe HTTP request path".into());
    if !raw_path.starts_with('/') {
        return Err(invalid());
    }
    let mut output = String::with_capacity(raw_path.len());
    let mut trailing_slash = false;
    for segment in raw_path.split('/') {
        let mut normalized = String::with_capacity(segment.len());
        let mut bytes = segment.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
                let byte =
                    ((digit().ok_or_else(invalid)? << 4) | digit().ok_or_else(invalid)?) as u8;
                if byte.is_ascii_control()
                    || matches!(byte, b'/' | b'\\' | b'%' | b'?' | b'#' | b';')
                {
                    return Err(invalid());
                }
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    normalized.push(char::from(byte));
                } else {
                    use std::fmt::Write;
                    write!(normalized, "%{byte:02X}").expect("writing to String");
                }
            } else if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,:=@".contains(&byte) {
                normalized.push(char::from(byte));
            } else {
                return Err(invalid());
            }
        }
        match normalized.as_str() {
            "" | "." => trailing_slash = true,
            ".." => return Err(invalid()),
            _ => {
                trailing_slash = false;
                output.push('/');
                output.push_str(&normalized);
            }
        }
    }
    if output.is_empty() || trailing_slash {
        output.push('/');
    }
    Ok(output)
}

#[derive(Clone, Debug, Default)]
pub struct EgressPolicy {
    pub allow_cidrs: Vec<IpNet>,
    pub allow_loopback: bool,
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, _, _] = ip.octets();
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || first == 0
                || first >= 224
                || (first == 100 && (64..128).contains(&second))
                || (first == 198 && matches!(second, 18 | 19))
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            // Allow global unicast space, excluding tunnel ranges that can
            // embed IPv4 destinations. Local/special-use ranges require opt-in.
            first & 0xe000 != 0x2000
                || first == 0x2002
                || (first == 0x2001 && ip.segments()[1] == 0)
        }
    }
}

impl EgressPolicy {
    pub fn is_blocked_ip(&self, ip: IpAddr) -> bool {
        is_blocked_ip(ip)
            && !(self.allow_loopback && ip.is_loopback())
            && !self.allow_cidrs.iter().any(|network| network.contains(&ip))
    }
}

pub async fn validate_outbound_url(
    url: &Url,
    policy: &EgressPolicy,
) -> MastResult<Vec<SocketAddr>> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(MastError::Validation("invalid HTTP upstream URL".into()));
    }
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| MastError::Validation("invalid upstream port".into()))?;
    let addresses = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Domain(host)) => tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| MastError::Upstream("upstream DNS lookup timed out".into()))?
        .map_err(|_| MastError::Upstream("upstream DNS lookup failed".into()))?
        .collect(),
        None => return Err(MastError::Validation("missing upstream host".into())),
    };
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| policy.is_blocked_ip(address.ip()))
    {
        return Err(MastError::Forbidden(
            "upstream address prohibited by egress policy".into(),
        ));
    }
    Ok(addresses)
}
