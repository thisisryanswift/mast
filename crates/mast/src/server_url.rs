//! The one place that decides which MAST addresses credentials and sessions may be sent to.

use std::fmt;

use url::{Host, Url};

/// A validated base URL without a trailing slash. It holds no credentials, query or fragment,
/// so it is safe to print, and equivalent spellings compare equal.
#[derive(Clone, Debug)]
pub struct ServerUrl {
    url: Url,
    /// The canonical spelling, which alone decides equality and names the cached session.
    text: String,
}

impl PartialEq for ServerUrl {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for ServerUrl {}

impl ServerUrl {
    /// Errors never repeat `raw`, which may contain a password.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let url = Url::parse(raw.trim()).map_err(|_| "the MAST URL is not a valid URL")?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err("the MAST URL must start with https:// or http://".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("the MAST URL must not contain credentials".into());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("the MAST URL must not contain a query or fragment".into());
        }
        if url.scheme() == "http" && !is_loopback(&url) {
            return Err(
                "the MAST URL must use https://; http:// is only accepted for localhost and \
                 loopback addresses"
                    .into(),
            );
        }
        let text = url.as_str().trim_end_matches('/').to_owned();
        Ok(Self { url, text })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Whether the connection is encrypted, as `Secure` cookies require.
    pub fn is_https(&self) -> bool {
        self.url.scheme() == "https"
    }
}

impl fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

pub fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_urls_are_equal_and_different_origins_are_not() {
        let key = |raw| ServerUrl::parse(raw).unwrap();
        let plain = key("https://mast.example.test");
        assert_eq!(plain.as_str(), "https://mast.example.test");
        assert_eq!(key("HTTPS://MAST.example.test:443/"), plain);
        let sub = key("https://mast.example.test/sub/");
        assert_eq!(sub.as_str(), "https://mast.example.test/sub");
        assert_eq!(key("https://mast.example.test/sub"), sub);
        assert_eq!(key("https://mast.example.test/sub//"), sub);
        assert_ne!(sub, plain);
        assert_ne!(sub, key("https://mast.example.test/SUB"));
        assert_ne!(sub, key("https://mast.example.test/sub/sub"));
        assert_ne!(sub, key("https://other.example.test/sub"));
        assert_ne!(key("https://mast.example.test:8443"), plain);
        assert_ne!(key("http://localhost"), key("https://localhost"));
    }

    #[test]
    fn plain_http_is_for_loopback_only() {
        for good in [
            "http://localhost:8443",
            "http://127.0.0.1:8443",
            "http://127.9.9.9",
            "http://[::1]:8443",
        ] {
            assert!(ServerUrl::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "http://mast.example.test",
            "http://192.0.2.1:8443",
            "http://localhost.example.test",
            "http://127.0.0.1.example.test",
            "http://0.0.0.0:8443",
        ] {
            let error = ServerUrl::parse(bad).unwrap_err();
            assert!(error.contains("must use https://"), "{bad}: {error}");
        }
    }

    #[test]
    fn errors_do_not_repeat_the_input() {
        for bad in [
            "https://user:very-secret@mast.example.test",
            "https://user:very-secret@mast.example.test:notaport",
            "https://mast.example.test/?token=very-secret",
            "https://mast.example.test/#very-secret",
            "ftp://very-secret",
            "very-secret",
        ] {
            let error = ServerUrl::parse(bad).unwrap_err();
            assert!(!error.contains("very-secret"), "{error}");
        }
    }
}
