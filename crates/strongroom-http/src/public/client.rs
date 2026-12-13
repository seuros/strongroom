//! Which client an admission budget belongs to: the TCP peer, or the address a
//! trusted proxy forwarded. Headers from any other peer are ignored.

use std::net::{IpAddr, Ipv6Addr};

use rama::extensions::ExtensionsRef as _;
use rama::http::{HeaderMap, Request};
use rama::net::stream::SocketInfo;
use strongroom_core::config::TrustedProxy;

const X_FORWARDED_FOR: &str = "x-forwarded-for";
/// Forwarding hops examined, right to left; longer chains stop at a proxy.
const MAX_HOPS: usize = 16;

#[derive(Debug)]
pub(super) struct ClientResolver {
    trusted: Box<[TrustedProxy]>,
}

/// The connection's peer and the client it speaks for. `None`: no socket info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Client {
    pub peer: Option<IpAddr>,
    pub ip: Option<IpAddr>,
}

impl Client {
    /// Budget key. IPv6 clients share their /64, the smallest routed block a host
    /// usually gets; unknown peers share one key.
    pub fn key(self) -> IpAddr {
        match self.ip {
            Some(IpAddr::V6(v6)) => {
                IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)))
            }
            Some(ip) => ip,
            None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}

impl ClientResolver {
    pub fn new(trusted: &[TrustedProxy]) -> Self {
        Self { trusted: trusted.into() }
    }

    pub fn resolve(&self, req: &Request) -> Client {
        let peer = req
            .extensions()
            .get_ref::<SocketInfo>()
            .map(|info| info.peer_addr().ip_addr().to_canonical());
        let ip = peer.map(|peer| {
            if self.trusts(peer) { self.forwarded(req.headers()).unwrap_or(peer) } else { peer }
        });
        Client { peer, ip }
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|block| block.contains(ip))
    }

    /// The rightmost hop no trusted proxy accounts for. An unparsable hop ends the
    /// walk at the nearest trusted one: anything left of it is client-supplied.
    fn forwarded(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut nearest = None;
        let hops = headers
            .get_all(X_FORWARDED_FOR)
            .iter()
            .rev()
            .flat_map(|value| value.as_bytes().rsplit(|byte| *byte == b','));
        for hop in hops.take(MAX_HOPS) {
            let Some(ip) = str::from_utf8(hop.trim_ascii())
                .ok()
                .and_then(|hop| hop.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
            else {
                return nearest;
            };
            if !self.trusts(ip) {
                return Some(ip);
            }
            nearest = Some(ip);
        }
        nearest
    }
}

#[cfg(test)]
mod tests;
