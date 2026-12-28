use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use mast_core::{MastError, MastResult};
use url::{Host, Url};

pub(crate) const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Exceptions to [`is_blocked_ip`]. The default allows public addresses only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EgressPolicy {
    pub allow_cidrs: Vec<IpNet>,
    pub allow_loopback: bool,
}

impl EgressPolicy {
    /// Builds a policy in canonical form (see [`Self::canonical`]).
    pub fn new(allow_cidrs: Vec<IpNet>, allow_loopback: bool) -> Self {
        Self {
            allow_cidrs,
            allow_loopback,
        }
        .canonical()
    }

    /// Parses stored CIDR strings. One invalid entry rejects the whole policy.
    pub fn parse<T: AsRef<str>>(allow_cidrs: &[T], allow_loopback: bool) -> MastResult<Self> {
        let allow_cidrs = allow_cidrs
            .iter()
            .map(|cidr| cidr.as_ref().parse())
            .collect::<Result<_, _>>()
            .map_err(|_| MastError::Validation("invalid egress CIDR".into()))?;
        Ok(Self::new(allow_cidrs, allow_loopback))
    }

    /// Host bits cleared, sorted, and without duplicates, so that equivalent spellings
    /// compare and hash equal.
    pub fn canonical(&self) -> Self {
        let mut allow_cidrs: Vec<IpNet> = self.allow_cidrs.iter().map(IpNet::trunc).collect();
        allow_cidrs.sort_unstable();
        allow_cidrs.dedup();
        Self {
            allow_cidrs,
            allow_loopback: self.allow_loopback,
        }
    }

    /// Whether the policy permits anything beyond public addresses.
    pub fn has_overrides(&self) -> bool {
        self.allow_loopback || !self.allow_cidrs.is_empty()
    }

    pub fn is_blocked_ip(&self, ip: IpAddr) -> bool {
        if !is_blocked_ip(ip) || (self.allow_loopback && ip.is_loopback()) {
            return false;
        }
        if !self.allow_cidrs.iter().any(|network| network.contains(&ip)) {
            return true;
        }
        // Allowing a translation prefix must not allow every IPv4 address behind it.
        match ip {
            IpAddr::V4(_) => false,
            IpAddr::V6(ip) => embedded_ipv4(ip)
                .into_iter()
                .any(|ip| self.is_blocked_ip(ip.into())),
        }
    }
}

/// Whether `ip` is anything other than an ordinary public unicast address.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_blocked_ipv4(ip),
        IpAddr::V6(ip) => is_blocked_ipv6(ip),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]          // this network, private, loopback, multicast, reserved
            | [100, 64..=127, ..]               // shared address space (CGNAT)
            | [169, 254, ..]                    // link-local, including cloud metadata
            | [172, 16..=31, ..]                // private
            | [192, 168, ..]                    // private
            | [192, 0, 0 | 2, _]                // IETF protocol assignments, documentation
            | [192, 88, 99, _]                  // 6to4 relay anycast
            | [198, 18 | 19, ..]                // benchmarking
            | [198, 51, 100, _]                 // documentation
            | [203, 0, 113, _]                  // documentation
            | [168, 63, 129, 16] // Azure host endpoint; looks public, is not
    )
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    let [first, second, third, ..] = ip.segments();
    // Only 2000::/3 is global unicast. Everything outside it is refused, which covers
    // loopback, unspecified, unique local, link-local, multicast, IPv4-mapped,
    // IPv4-translated, IPv4-compatible, and both NAT64 prefixes.
    first & 0xe000 != 0x2000
        || first == 0x2002 // 6to4
        || matches!(
            (first, second),
            (0x2001, 0) // Teredo
                | (0x2001, 0x0db8) // documentation
                | (0x2001, 0x0010..=0x001f) // ORCHID
                | (0x2001, 0x0020..=0x002f) // ORCHIDv2
                | (0x3fff, 0..=0x0fff) // documentation
        )
        || (first, second, third) == (0x2001, 2, 0) // benchmarking
}

/// IPv4 addresses that `ip` stands for under the IPv4-mapped (`::ffff:0:0/96`),
/// IPv4-translated (`::ffff:0:0:0/96`), IPv4-compatible (`::/96`), and NAT64
/// (`64:ff9b::/96`, `64:ff9b:1::/48`) formats. Empty for every other address.
///
/// `64:ff9b:1::/48` does not say where a network put the IPv4 address, so each RFC 6052
/// layout that fits is returned and callers must accept all of them.
pub fn embedded_ipv4(ip: Ipv6Addr) -> Vec<Ipv4Addr> {
    let octets = ip.octets();
    let pick = |[a, b, c, d]: [usize; 4]| Ipv4Addr::new(octets[a], octets[b], octets[c], octets[d]);
    let last = pick([12, 13, 14, 15]);
    match ip.segments() {
        // `::1` is IPv6 loopback, not an embedded 0.0.0.1.
        [0, 0, 0, 0, 0, 0, 0, 1] => Vec::new(),
        [0, 0, 0, 0, 0, 0 | 0xffff, _, _]
        | [0, 0, 0, 0, 0xffff, 0, _, _]
        | [0x64, 0xff9b, 0, 0, 0, 0, _, _] => vec![last],
        [0x64, 0xff9b, 1, ..] => {
            // Octet 8 is reserved in the /48, /56 and /64 layouts.
            let layouts = [
                pick([6, 7, 9, 10]),
                pick([7, 9, 10, 11]),
                pick([9, 10, 11, 12]),
                last,
            ];
            // A layout the network does not use usually reads as 0.x.x.x padding.
            let mut found: Vec<_> = layouts
                .into_iter()
                .filter(|ip| ip.octets()[0] != 0)
                .collect();
            if found.is_empty() {
                found.push(last);
            }
            found
        }
        _ => Vec::new(),
    }
}

fn blocked() -> MastError {
    MastError::Forbidden("upstream address prohibited by egress policy".into())
}

/// Applies the resolver's rule to a complete answer: no addresses, or any blocked one,
/// refuses all of it.
pub(crate) fn check_addresses(addresses: &[SocketAddr], policy: &EgressPolicy) -> MastResult<()> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| policy.is_blocked_ip(address.ip()))
    {
        return Err(blocked());
    }
    Ok(())
}

/// Checks what can be known without DNS: an HTTP(S) scheme, a host, and, when the host is
/// an IP literal, that `policy` allows it. HTTP clients never pass literals to a DNS
/// resolver, so this must run before every request. [`crate::EgressClient`] does so.
pub fn check_url_literal(url: &Url, policy: &EgressPolicy) -> MastResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(MastError::Validation("invalid HTTP upstream URL".into()));
    }
    let ip: IpAddr = match url.host() {
        Some(Host::Ipv4(ip)) => ip.into(),
        Some(Host::Ipv6(ip)) => ip.into(),
        Some(Host::Domain(_)) => return Ok(()),
        None => return Err(MastError::Validation("missing upstream host".into())),
    };
    if policy.is_blocked_ip(ip) {
        return Err(blocked());
    }
    Ok(())
}

pub(crate) async fn lookup(host: &str, port: u16) -> MastResult<Vec<SocketAddr>> {
    Ok(
        tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| MastError::Upstream("upstream DNS lookup timed out".into()))?
            .map_err(|_| MastError::Upstream("upstream DNS lookup failed".into()))?
            .collect(),
    )
}

/// Validates a URL and resolves it. The caller must connect to the returned addresses;
/// resolving the host again would discard the check.
pub async fn validate_outbound_url(
    url: &Url,
    policy: &EgressPolicy,
) -> MastResult<Vec<SocketAddr>> {
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(MastError::Validation("invalid HTTP upstream URL".into()));
    }
    check_url_literal(url, policy)?;
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| MastError::Validation("invalid upstream port".into()))?;
    let addresses = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Domain(host)) => lookup(host, port).await?,
        None => return Err(MastError::Validation("missing upstream host".into())),
    };
    check_addresses(&addresses, policy)?;
    Ok(addresses)
}
