//! Trusted proxy networks: the only peers whose forwarding headers are believed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Deserialize;

use super::{ConfigError, invalid};

/// An IP address or CIDR block, stored with its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct TrustedProxy {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxy {
    /// Parses `10.0.0.0/8`, `fd00::/8` or a bare address (one host).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for malformed blocks, set host bits, or
    /// IPv4-mapped IPv6 notation (write the IPv4 block instead).
    pub fn new(value: &str) -> Result<Self, ConfigError> {
        let error = || {
            invalid(
                "server.trusted_proxies",
                "must contain addresses or CIDR blocks with zero host bits, e.g. `10.0.0.0/8`",
            )
        };
        let (address, prefix) = value.split_once('/').map_or((value, None), |(a, p)| (a, Some(p)));
        let network: IpAddr = address.parse().map_err(|_| error())?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                digits.parse().map_err(|_| error())?
            }
            Some(_) => return Err(error()),
        };
        (prefix <= max && network.to_canonical() == network && mask(network, prefix) == network)
            .ok_or_else(error)?;
        Ok(Self { network, prefix })
    }

    /// Whether `ip` (IPv4-mapped IPv6 counts as IPv4) is inside this block.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.network.is_ipv4() && mask(ip, self.prefix) == self.network
    }
}

impl TryFrom<String> for TrustedProxy {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let keep = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & keep))
        }
        IpAddr::V6(v6) => {
            let keep = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & keep))
        }
    }
}

#[cfg(test)]
mod tests;
