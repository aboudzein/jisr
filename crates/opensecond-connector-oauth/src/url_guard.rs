//! `HTTPS` + server-side request forgery (`SSRF`) guards for metadata and registration fetches.
//!
//! Discovery URLs come from untrusted places (a user-pasted server URL, a
//! `WWW-Authenticate` header, or another metadata document), so every outbound
//! request made by [`crate::OAuthDiscoveryClient`] is checked here first:
//!
//! - scheme must be `https` (plain `http` only for loopback when explicitly allowed);
//! - no embedded credentials and no fragment;
//! - IP-literal hosts in private, loopback, link-local (including cloud metadata
//!   `169.254.169.254`), carrier-grade NAT, unique-local, multicast, or reserved ranges
//!   are rejected, as are `localhost`-style names;
//! - hostnames are resolved through [`PublicOnlyResolver`], which drops non-public
//!   addresses so DNS rebinding cannot reach internal hosts either.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use crate::error::OAuthError;

/// Outbound URL policy for discovery and registration requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UrlPolicy {
    /// Allow `http://` and `https://` to loopback hosts (`127.0.0.0/8`, `::1`, `localhost`).
    ///
    /// Only for local development and tests; production keeps this `false`.
    pub allow_loopback: bool,
}

impl UrlPolicy {
    /// Strict production policy: public `HTTPS` hosts only.
    pub const fn strict() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Development/test policy that additionally allows loopback hosts over `http`.
    pub const fn allow_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
    }

    /// Parses and validates `raw` against this policy.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InsecureUrl`] describing the first violated rule.
    pub fn check(&self, raw: &str) -> Result<Url, OAuthError> {
        let url = Url::parse(raw.trim())
            .map_err(|err| OAuthError::InsecureUrl(format!("`{raw}` is not a valid URL: {err}")))?;
        self.check_url(&url)?;
        Ok(url)
    }

    /// Validates an already parsed URL against this policy.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InsecureUrl`] describing the first violated rule.
    pub fn check_url(&self, url: &Url) -> Result<(), OAuthError> {
        let insecure = |why: &str| Err(OAuthError::InsecureUrl(format!("`{url}` {why}")));
        if !url.username().is_empty() || url.password().is_some() {
            return insecure("must not embed credentials");
        }
        if url.fragment().is_some() {
            return insecure("must not contain a fragment");
        }
        let loopback = match url.host() {
            None => return insecure("has no host"),
            Some(Host::Domain(domain)) => {
                let d = domain.trim_end_matches('.').to_ascii_lowercase();
                if d == "localhost" || d.ends_with(".localhost") {
                    true
                } else if d.is_empty() || !d.contains('.') {
                    return insecure("must use a fully qualified public host name");
                } else {
                    false
                }
            }
            Some(Host::Ipv4(ip)) => {
                if ip.is_loopback() {
                    true
                } else if !is_public_ip(IpAddr::V4(ip)) {
                    return insecure("targets a private or reserved address");
                } else {
                    false
                }
            }
            Some(Host::Ipv6(ip)) => {
                if ip.is_loopback() {
                    true
                } else if !is_public_ip(IpAddr::V6(ip)) {
                    return insecure("targets a private or reserved address");
                } else {
                    false
                }
            }
        };
        match (url.scheme(), loopback) {
            (_, true) if !self.allow_loopback => insecure("targets a loopback host"),
            ("https", _) | ("http", true) => Ok(()),
            _ => insecure("must use https"),
        }
    }
}

/// Returns `true` only for globally routable unicast addresses.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            let seg = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 address.
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                let [a, b] = seg[6].to_be_bytes();
                let [c, d] = seg[7].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || is_documentation_v6(v6)
                || seg[0] & 0xffc0 == 0xfec0) // deprecated site-local fec0::/10
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // carrier-grade NAT 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
        || (a == 198 && (b == 18 || b == 19)) // benchmarking 198.18.0.0/15
        || a >= 240) // reserved 240.0.0.0/4
}

fn is_documentation_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0x2001 && seg[1] == 0x0db8
}

/// `reqwest` DNS resolver that only returns public addresses (loopback optionally).
#[derive(Debug, Clone, Copy, Default)]
pub struct PublicOnlyResolver {
    allow_loopback: bool,
}

impl PublicOnlyResolver {
    /// Creates a resolver following `policy`.
    pub const fn new(policy: UrlPolicy) -> Self {
        Self {
            allow_loopback: policy.allow_loopback,
        }
    }
}

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = resolved
                .filter(|addr| {
                    is_public_ip(addr.ip()) || (allow_loopback && addr.ip().is_loopback())
                })
                .collect();
            if allowed.is_empty() {
                return Err(format!("`{host}` resolved only to non-public addresses").into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_rejects_unsafe_urls() {
        let strict = UrlPolicy::strict();
        for bad in [
            "http://auth.example.com/",
            "ftp://auth.example.com/",
            "https://user:pw@auth.example.com/",
            "https://auth.example.com/#frag",
            "https://localhost/",
            "https://api.localhost/",
            "https://intranet/",
            "https://127.0.0.1/",
            "https://10.0.0.5/",
            "https://172.16.0.5/",
            "https://192.168.1.10/",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:10.0.0.5]/",
            "https://[64:ff9b::a00:5]/",
            "not a url",
        ] {
            assert!(strict.check(bad).is_err(), "{bad} should be rejected");
        }
        for good in [
            "https://auth.example.com/",
            "https://auth.example.com:8443/tenant/a?x=1",
            "https://93.184.215.14/",
            "https://[2606:4700::1111]/",
        ] {
            assert!(strict.check(good).is_ok(), "{good} should be accepted");
        }
    }

    #[test]
    fn loopback_policy_allows_local_http_only_for_loopback() {
        let dev = UrlPolicy::allow_loopback();
        assert!(dev.check("http://127.0.0.1:8080/").is_ok());
        assert!(dev.check("http://localhost:3000/").is_ok());
        assert!(dev.check("http://[::1]:9000/").is_ok());
        assert!(dev.check("http://auth.example.com/").is_err());
        assert!(dev.check("https://10.0.0.5/").is_err());
    }
}
