//! Redirect URI registration and matching for public OAuth clients.
//!
//! Registration admits `https` with a host; `http` on the loopback IP literals
//! `127.0.0.1` and `[::1]` (RFC 8252 §7.3); `http://localhost` (current MCP
//! clients use it; RFC 8252 §8.3 discourages it); and a native app's
//! private-use scheme (RFC 8252 §7.1): a lower-case reverse domain name
//! (`com.example.app`, at least one dot, so `http`, `javascript`, `data` or
//! `file` never qualify) followed by `:/` and a path, with no authority
//! (`com.example.app:/callback`, never `com.example.app://callback`). No
//! fragment, no userinfo, at most [`MAX_REDIRECT_URI_BYTES`], visible ASCII
//! only, and no query parameter named like one the authorization response
//! itself carries ([`RESERVED_QUERY_PARAMETERS`]), however it is
//! percent-encoded.
//!
//! Matching is an exact string comparison, except on loopback (RFC 8252 §7.3,
//! §8.4): a registered **IP literal** URI matches the same URI on any port,
//! and a `localhost` URI registered **without a port** matches the same URI on
//! any port. A `localhost` registration with a port matches exactly.
//!
//! Whether a private-use scheme belongs to the client (Matrix requires it to
//! be the reverse of the `client_uri` host) is the application's to check:
//! [`private_use_scheme`] and [`private_use_domain`] give it the pieces.

use std::fmt;

use url::Url;

/// Longest redirect URI accepted, in bytes.
pub const MAX_REDIRECT_URI_BYTES: usize = 512;

/// Query parameters the authorization response sets: a registered URI holding
/// one would let the client's own value shadow or confuse Strongroom's.
pub const RESERVED_QUERY_PARAMETERS: [&str; 6] =
    ["code", "state", "iss", "error", "error_description", "error_uri"];

/// The loopback IP literals whose port may vary.
const LOOPBACK_LITERALS: [&str; 2] = ["127.0.0.1", "[::1]"];

/// What kind of redirect URI a registration holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// `https` with a host.
    Https,
    /// `http` on `127.0.0.1` or `[::1]`: any port matches.
    LoopbackIp,
    /// `http://localhost`: registered without a port, any port matches;
    /// registered with one, matched exactly.
    Localhost,
    /// A native app's private-use scheme (`com.example.app:/callback`):
    /// matched exactly.
    PrivateUse,
}

impl RedirectKind {
    /// `http` on a loopback host: an IP literal or `localhost`.
    #[must_use]
    pub const fn is_loopback(self) -> bool {
        matches!(self, Self::LoopbackIp | Self::Localhost)
    }
}

/// Why a redirect URI cannot be registered. Never echoes the URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectUriError {
    /// Empty, or longer than [`MAX_REDIRECT_URI_BYTES`].
    Length,
    /// A space, control or non-ASCII byte.
    Characters,
    /// Not an absolute URI the parser accepts.
    Malformed,
    /// Neither `https`, loopback `http` nor a reverse-domain private-use
    /// scheme, or the scheme is not lowercase.
    Scheme,
    /// A private-use scheme URI that is not `scheme:/path`: an authority
    /// (`scheme://`) or no path.
    PrivateUse,
    /// `http` on a host other than the loopback literals or `localhost`, an
    /// `https` URI without a host, or a malformed port.
    Host,
    /// A `#fragment`.
    Fragment,
    /// `user:password@` in the authority.
    Userinfo,
    /// A query parameter in [`RESERVED_QUERY_PARAMETERS`].
    ReservedParameter,
}

impl fmt::Display for RedirectUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "redirect URI is empty or longer than 512 bytes",
            Self::Characters => "redirect URI holds a space, control or non-ASCII byte",
            Self::Malformed => "redirect URI is not an absolute URI",
            Self::Scheme => {
                "redirect URI must use https, http on a loopback host, or a reverse-domain \
                 private-use scheme"
            }
            Self::PrivateUse => {
                "a private-use redirect URI must be scheme:/path, without an authority"
            }
            Self::Host => "redirect URI host or port is not allowed",
            Self::Fragment => "redirect URI must not have a fragment",
            Self::Userinfo => "redirect URI must not carry userinfo",
            Self::ReservedParameter => "redirect URI query names a reserved parameter",
        })
    }
}

impl std::error::Error for RedirectUriError {}

/// The raw pieces of an `http(s)://authority/rest` string.
struct Parts<'a> {
    https: bool,
    authority: &'a str,
    host: &'a str,
    port: Option<&'a str>,
    /// Path and query, as written.
    rest: &'a str,
}

/// Splits the raw string without normalizing anything; `None` for any other
/// scheme or an authority that is not `host[:port]`.
fn parts(uri: &str) -> Option<Parts<'_>> {
    let (https, after) = if let Some(after) = uri.strip_prefix("https://") {
        (true, after)
    } else {
        (false, uri.strip_prefix("http://")?)
    };
    let end = after.find(['/', '?']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let (host, tail) = authority.split_at(close + 1);
        match tail {
            "" => (host, None),
            tail => (host, Some(tail.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    Some(Parts { https, authority, host, port, rest })
}

/// A port as written: 1 to 5 digits, 1 to 65535.
fn valid_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// Whether `scheme` is a lower-case reverse domain name: at least two
/// dot-separated labels of 1 to 63 of `a-z`, `0-9` and `-`, none starting or
/// ending with `-`, the first starting with a letter (RFC 3986 §3.1).
fn reverse_domain(scheme: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    scheme.len() <= 253
        && scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme.contains('.')
        && scheme.split('.').all(label)
}

/// The scheme of `uri` when it is a reverse-domain private-use one, and
/// whether what follows is `:/path` without an authority.
fn private_use_parts(uri: &str) -> Option<(&str, bool)> {
    let (scheme, rest) = uri.split_once(':')?;
    reverse_domain(scheme).then(|| (scheme, rest.starts_with('/') && !rest.starts_with("//")))
}

/// The scheme of a registrable private-use redirect URI
/// (`com.example.app:/cb` gives `com.example.app`); `None` for any other URI.
#[must_use]
pub fn private_use_scheme(uri: &str) -> Option<&str> {
    match validate_redirect_uri(uri) {
        Ok(RedirectKind::PrivateUse) => private_use_parts(uri).map(|(scheme, _)| scheme),
        _ => None,
    }
}

/// The domain a registrable private-use redirect URI's scheme names.
///
/// Its labels reversed (`com.example.app:/cb` gives `app.example.com`), to
/// compare with the host of the client's own URI; `None` for any other URI.
#[must_use]
pub fn private_use_domain(uri: &str) -> Option<String> {
    private_use_scheme(uri).map(|scheme| scheme.rsplit('.').collect::<Vec<_>>().join("."))
}

/// Checks `uri` against the registration rules.
///
/// # Errors
///
/// The first rule `uri` breaks.
pub fn validate_redirect_uri(uri: &str) -> Result<RedirectKind, RedirectUriError> {
    if uri.is_empty() || uri.len() > MAX_REDIRECT_URI_BYTES {
        return Err(RedirectUriError::Length);
    }
    if !crate::visible_ascii(uri) {
        return Err(RedirectUriError::Characters);
    }
    if uri.contains('#') {
        return Err(RedirectUriError::Fragment);
    }
    let raw = parts(uri);
    match &raw {
        Some(raw) => check_authority(raw)?,
        None => match private_use_parts(uri) {
            Some((_, true)) => {}
            Some((_, false)) => return Err(RedirectUriError::PrivateUse),
            None => return Err(RedirectUriError::Scheme),
        },
    }
    let parsed = Url::parse(uri).map_err(|_| RedirectUriError::Malformed)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RedirectUriError::Userinfo);
    }
    if parsed.fragment().is_some() {
        return Err(RedirectUriError::Fragment);
    }
    let kind = match raw {
        Some(raw) => web_kind(&raw, &parsed)?,
        None if parsed.has_host() => return Err(RedirectUriError::PrivateUse),
        None => RedirectKind::PrivateUse,
    };
    let reserved = parsed.query_pairs().any(|(name, _)| {
        RESERVED_QUERY_PARAMETERS.iter().any(|reserved| name.eq_ignore_ascii_case(reserved))
    });
    if reserved {
        return Err(RedirectUriError::ReservedParameter);
    }
    Ok(kind)
}

/// The raw authority of an `http(s)://` URI: no userinfo, a host, a valid
/// port when one is written.
fn check_authority(raw: &Parts<'_>) -> Result<(), RedirectUriError> {
    if raw.authority.contains('@') {
        return Err(RedirectUriError::Userinfo);
    }
    if raw.host.is_empty() || !raw.port.is_none_or(valid_port) {
        return Err(RedirectUriError::Host);
    }
    Ok(())
}

/// The kind of an `http(s)://` URI, by its raw pieces and as parsed.
fn web_kind(raw: &Parts<'_>, parsed: &Url) -> Result<RedirectKind, RedirectUriError> {
    if parsed.host().is_none() {
        return Err(RedirectUriError::Host);
    }
    if raw.https {
        Ok(RedirectKind::Https)
    } else if LOOPBACK_LITERALS.contains(&raw.host) {
        Ok(RedirectKind::LoopbackIp)
    } else if raw.host == "localhost" {
        Ok(RedirectKind::Localhost)
    } else {
        Err(RedirectUriError::Host)
    }
}

/// Whether `requested` is a match for the registered URI `registered`.
///
/// Exact, except that a registered loopback IP literal URI, or a `localhost`
/// URI registered without a port, matches the same URI on any port.
/// `requested` must itself pass the registration rules.
#[must_use]
pub fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    let Ok(kind) = validate_redirect_uri(requested) else {
        return false;
    };
    if registered == requested {
        return true;
    }
    if !kind.is_loopback() || validate_redirect_uri(registered) != Ok(kind) {
        return false;
    }
    match (parts(registered), parts(requested)) {
        (Some(registered), Some(requested)) => {
            let any_port = kind == RedirectKind::LoopbackIp || registered.port.is_none();
            any_port && registered.host == requested.host && registered.rest == requested.rest
        }
        _ => false,
    }
}

/// The first registered URI `requested` matches, if any.
#[must_use]
pub fn find_redirect_uri<'a, S: AsRef<str>>(
    registered: &'a [S],
    requested: &str,
) -> Option<&'a str> {
    registered
        .iter()
        .map(AsRef::as_ref)
        .find(|candidate| redirect_uri_matches(candidate, requested))
}

#[cfg(test)]
mod tests;
