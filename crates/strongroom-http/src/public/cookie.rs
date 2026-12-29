//! Secret session cookies and unambiguous bearer/cookie credential selection.

use std::fmt::{self, Write as _};
use std::time::SystemTime;

use jiff::Timestamp;
use rama::http::header::{AUTHORIZATION, COOKIE, InvalidHeaderValue};
use rama::http::headers::util::HttpDate;
use rama::http::{HeaderMap, HeaderValue};
use strongroom_core::auth::session::SessionToken;
use strongroom_core::config::CookieConfig;
/// `; Expires=` plus an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
const EXPIRES_LEN: usize = "; Expires=".len() + 29;
const MAX_AGE: &str = "; Max-Age=";

/// `Set-Cookie` pieces rendered once from config; per response only the token
/// and expiry are formatted.
#[derive(Debug, Clone)]
pub struct SessionCookie {
    name: Box<str>,
    /// `; Path=..[; Secure][; HttpOnly]; SameSite=..`
    attributes: Box<str>,
    /// Expires the cookie immediately (logout).
    clear: HeaderValue,
}

impl SessionCookie {
    /// Pre-renders the attributes and the clearing header for `config`.
    pub fn new(config: &CookieConfig) -> Result<Self, InvalidHeaderValue> {
        let attributes = fmt::from_fn(|f| {
            write!(f, "; Path={}", config.path)?;
            if config.secure {
                f.write_str("; Secure")?;
            }
            if config.http_only {
                f.write_str("; HttpOnly")?;
            }
            write!(f, "; SameSite={}", config.same_site.as_str())
        })
        .to_string();
        let mut clear = HeaderValue::try_from(format!("{}=; Max-Age=0{attributes}", config.name))?;
        clear.set_sensitive(true);
        Ok(Self {
            name: config.name.as_str().into(),
            attributes: attributes.into_boxed_str(),
            clear,
        })
    }

    /// Sensitive `Set-Cookie` value carrying the bearer secret until expiry.
    pub fn issue(
        &self,
        token: &SessionToken,
        expires_at: Timestamp,
    ) -> Result<HeaderValue, InvalidHeaderValue> {
        let mut header = HeaderValue::try_from(self.render(token, expires_at, Timestamp::now()))?;
        header.set_sensitive(true);
        Ok(header)
    }

    /// Renders the cookie into a buffer sized up front, so it is allocated once and
    /// handed to the `HeaderValue` without a copy. `Max-Age` wins over `Expires`
    /// where both are understood, so skewed client clocks do not stretch sessions.
    fn render(&self, token: &SessionToken, expires_at: Timestamp, now: Timestamp) -> String {
        let max_age = expires_at.duration_since(now).as_secs().max(0).cast_unsigned();
        let digits = max_age.checked_ilog10().map_or(1, |log| log as usize + 1);
        let len = self.name.len()
            + 1
            + SessionToken::WIRE_LEN
            + EXPIRES_LEN
            + MAX_AGE.len()
            + digits
            + self.attributes.len();
        let mut value = String::with_capacity(len);
        let wire = token.expose();
        write!(
            value,
            "{}={}; Expires={}{MAX_AGE}{max_age}{}",
            self.name,
            wire.as_str(),
            HttpDate::from(SystemTime::try_from(expires_at).unwrap_or(SystemTime::UNIX_EPOCH)),
            self.attributes,
        )
        .expect("formatting into a String cannot fail");
        value
    }

    /// `Set-Cookie` value that deletes the session cookie.
    pub fn clear(&self) -> HeaderValue {
        self.clear.clone()
    }

    /// The session cookie this request carries, ignoring any Authorization.
    ///
    /// Used where the cookie itself is the subject (it is about to be replaced
    /// or cleared), never to fall back to it for an explicit bearer request.
    pub fn presented_cookie(&self, headers: &HeaderMap) -> Option<SessionToken> {
        cookie_token(headers, &self.name)
    }

    /// Selects exactly one credential, preferring explicit Authorization.
    ///
    /// Any Authorization header suppresses cookie fallback, including malformed
    /// or duplicate headers. Duplicate matching cookies are rejected too.
    pub fn token(&self, headers: &HeaderMap) -> Option<SessionToken> {
        if headers.contains_key(AUTHORIZATION) {
            return bearer_token(headers);
        }
        cookie_token(headers, &self.name)
    }
}

/// The scheme is case-insensitive; only protocol SP/HTAB are trimmed.
fn bearer_token(headers: &HeaderMap) -> Option<SessionToken> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.trim_matches([' ', '\t']).split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    token.trim_matches([' ', '\t']).parse().ok()
}

/// Exactly one matching cookie across all Cookie headers, including HTTP/2 splits.
///
/// Scans bytes: another cookie's non-ASCII value must not disable this one.
fn cookie_token(headers: &HeaderMap, name: &str) -> Option<SessionToken> {
    let mut found = None;
    for header in headers.get_all(COOKIE) {
        for pair in header.as_bytes().split(|byte| *byte == b';') {
            let mut parts = pair.splitn(2, |byte| *byte == b'=');
            let (key, value) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
            if key.trim_ascii() == name.as_bytes() {
                if found.is_some() {
                    return None;
                }
                found = Some(value.trim_ascii());
            }
        }
    }
    str::from_utf8(found?).ok().filter(|value| value.is_ascii())?.parse().ok()
}

#[cfg(test)]
mod tests;
