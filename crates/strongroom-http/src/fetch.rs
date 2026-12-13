//! Fetching a small JSON document from a URL a stranger chose.
//!
//! The URL comes from a request, so the fetch must not become a way to reach
//! what only this host can reach. The destination is `https` only and every
//! address it resolves to must be public: private, loopback, link-local and
//! the other special ranges are dropped from the resolver's answer itself, so
//! the connection is made to an address that was checked, not to a name that
//! may resolve differently a moment later. A literal address in the URL is
//! checked the same way. Nothing is redirected: any answer but `200` fails.
//! The body is read up to a cap and the whole fetch has a deadline.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rama::Service as _;
use rama::dns::client::GlobalDnsResolver;
use rama::dns::client::resolver::DnsAddressResolver;
use rama::futures::{Stream, StreamExt as _};
use rama::graceful::WeakScope;
use rama::http::client::EasyHttpConnectorBuilder;
use rama::http::{Body, Request, StatusCode, body::util::BodyExt as _};
use rama::net::address::{Domain, Ipv6AddrWithOptZone};
use rama::tls::client::TlsClientConfig;

/// A fetched document and how long its server says it stays fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub body: Vec<u8>,
    /// `Cache-Control: max-age`, unless the answer forbids storing it.
    pub max_age: Option<Duration>,
}

/// Why a document was not fetched. Carries nothing of the URL or the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("the URL is not https with a host, or names an address that is not public")]
    Destination,
    #[error("the server did not answer in time")]
    Timeout,
    #[error("the server could not be reached")]
    Unreachable,
    #[error("the server did not answer 200")]
    Status,
    #[error("the answer is not JSON")]
    ContentType,
    #[error("the answer is larger than the limit")]
    TooLarge,
}

/// Set by tests that serve documents from loopback.
#[cfg(test)]
pub static UNGUARDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Which addresses a fetch may connect to.
#[derive(Debug, Clone, Copy)]
pub struct Fetcher {
    admit: fn(IpAddr) -> bool,
}

impl Fetcher {
    /// Public addresses only: the one production uses.
    #[must_use]
    pub const fn public() -> Self {
        Self { admit: public_address }
    }

    /// What the service fetches with: public addresses only.
    #[cfg(not(test))]
    #[must_use]
    pub const fn for_service() -> Self {
        Self::public()
    }

    /// What the service fetches with under test: any address once a test
    /// asked for it, because test servers listen on loopback. Production has
    /// no such switch.
    #[cfg(test)]
    #[must_use]
    pub fn for_service() -> Self {
        if UNGUARDED.load(std::sync::atomic::Ordering::Relaxed) {
            return Self { admit: |_| true };
        }
        Self::public()
    }

    /// `GET`s `url` and answers its body, at most `cap` bytes, within
    /// `deadline`.
    ///
    /// # Errors
    ///
    /// The first thing that went wrong; see [`FetchError`].
    pub async fn json(
        &self,
        url: &str,
        cap: usize,
        deadline: Duration,
    ) -> Result<Fetched, FetchError> {
        tokio::time::timeout(deadline, self.get(url, cap)).await.map_err(|_| FetchError::Timeout)?
    }

    async fn get(&self, url: &str, cap: usize) -> Result<Fetched, FetchError> {
        let url = url::Url::parse(url).map_err(|_| FetchError::Destination)?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(FetchError::Destination);
        }
        // A literal address never reaches the resolver: check it here.
        let literal = match url.host() {
            Some(url::Host::Ipv4(address)) => Some(IpAddr::V4(address)),
            Some(url::Host::Ipv6(address)) => Some(IpAddr::V6(address)),
            Some(url::Host::Domain(_)) => None,
            None => return Err(FetchError::Destination),
        };
        if literal.is_some_and(|address| !(self.admit)(address)) {
            return Err(FetchError::Destination);
        }
        let request = Request::get(url.as_str())
            .header("accept", "application/json")
            .body(Body::empty())
            .map_err(|_| FetchError::Destination)?;
        // No proxy, whatever the environment says: a proxy would resolve the
        // name itself, past the address check. No pool: one request.
        let client = EasyHttpConnectorBuilder::new(WeakScope::detached())
            .with_default_transport_connector()
            .with_dns_address_resolver(Guarded {
                inner: GlobalDnsResolver::new(),
                admit: self.admit,
            })
            .without_proxy_support()
            .with_tls_support_using_rustls(TlsClientConfig::default_http())
            .with_default_http_connector()
            .without_connection_pool()
            // One request to the checked origin: never an advertised alternative.
            .without_alt_svc()
            .build_client();
        let response = client.serve(request).await.map_err(|_| FetchError::Unreachable)?;
        drop(client);
        // A redirect is refused like any other answer: its target was never
        // checked, and following it is how a public name leads inside.
        if response.status() != StatusCode::OK {
            return Err(FetchError::Status);
        }
        let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok());
        if !header("content-type").is_some_and(json_content_type) {
            return Err(FetchError::ContentType);
        }
        let max_age = header("cache-control").and_then(max_age);
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|_| FetchError::Unreachable)?.into_data() {
                if data.len() > cap - bytes.len() {
                    return Err(FetchError::TooLarge);
                }
                bytes.extend_from_slice(&data);
            }
        }
        Ok(Fetched { body: bytes, max_age })
    }
}

/// `application/json` or `application/<anything>+json`, parameters ignored.
fn json_content_type(value: &str) -> bool {
    let media = value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    media == "application/json"
        || media.strip_prefix("application/").is_some_and(|subtype| subtype.ends_with("+json"))
}

/// The `max-age` of a `Cache-Control` value, or nothing when the answer must
/// not be stored or names none.
fn max_age(value: &str) -> Option<Duration> {
    let mut seconds = None;
    for directive in value.split(',') {
        let directive = directive.trim().to_ascii_lowercase();
        if directive == "no-store" || directive == "no-cache" || directive == "private" {
            return None;
        }
        if let Some(age) = directive.strip_prefix("max-age=") {
            seconds = age.parse::<u64>().ok();
        }
    }
    seconds.map(Duration::from_secs)
}

/// The system resolver, minus every address a fetch may not connect to.
#[derive(Debug, Clone)]
struct Guarded {
    inner: GlobalDnsResolver,
    admit: fn(IpAddr) -> bool,
}

impl DnsAddressResolver for Guarded {
    type Error = <GlobalDnsResolver as DnsAddressResolver>::Error;

    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        let admit = self.admit;
        self.inner.lookup_ipv4(domain).filter(move |answer| {
            std::future::ready(answer.as_ref().map_or(true, |address| admit(IpAddr::V4(*address))))
        })
    }

    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        let admit = self.admit;
        // A zone only names the interface: the address is what gets admitted.
        self.inner.lookup_ipv6(domain).filter(move |answer| {
            std::future::ready(
                answer.as_ref().map_or(true, |address| admit(IpAddr::V6(address.ip_addr()))),
            )
        })
    }
}

/// Whether an address is on the public internet: not this host, not a private
/// or shared network, not link-local, multicast, documentation or reserved
/// space, and not an IPv6 form that carries such an IPv4 address inside it.
#[must_use]
pub fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

const fn public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
        // 100.64.0.0/10: carrier-grade NAT.
        || (a == 100 && (b & 0xc0) == 64)
        // 192.0.0.0/24: protocol assignments.
        || (a == 192 && b == 0 && c == 0)
        // 198.18.0.0/15: benchmarking.
        || (a == 198 && (b & 0xfe) == 18)
        // 240.0.0.0/4: reserved.
        || a >= 240)
}

fn public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    // Forms that are an IPv4 address in IPv6 clothing answer for that address.
    if let Some(v4) = address.to_ipv4_mapped() {
        return public_v4(v4);
    }
    match segments {
        // 64:ff9b::/96 (NAT64) carries the IPv4 address in its last 32 bits,
        // 2002::/16 (6to4) in the 32 bits after the prefix.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => {
            return public_v4(embedded(high, low));
        }
        // 64:ff9b:1::/48: NAT64 for local use.
        [0x64, 0xff9b, 1, ..] => return false,
        _ => {}
    }
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        // ::/96: the deprecated IPv4-compatible form.
        || segments[..6] == [0; 6]
        // fc00::/7: unique local.
        || (segments[0] & 0xfe00) == 0xfc00
        // fe80::/10: link-local; fec0::/10: the deprecated site-local.
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        // 100::/64: discard-only.
        || segments[..4] == [0x100, 0, 0, 0]
        // 2001::/23: protocol assignments, Teredo among them.
        || (segments[0] == 0x2001 && segments[1] < 0x200)
        // 2001:db8::/32 and 3fff::/20: documentation.
        || (segments[0] == 0x2001 && segments[1] == 0xdb8)
        || (segments[0] == 0x3fff && segments[1] < 0x1000))
}

#[cfg(test)]
mod tests;
