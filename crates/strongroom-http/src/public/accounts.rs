//! Fixed namespace routes and trusted scope selection. Adapter tables never
//! reach SQL. A registering namespace gets its link confirmation route here,
//! and a namespace with a service key its recovery route; registration and
//! the issuing of links are served on the service listener only.

use rama::http::header::InvalidHeaderValue;
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::{Config, UnverifiedGrace};

use super::decode;
use super::{ApiError, LoginBody, SessionCookie};
use serde::Deserialize;
use std::borrow::Cow;

/// One set of routes: the unscoped compatibility set or a named namespace.
#[derive(Debug)]
pub(super) struct Account {
    /// Empty for the unscoped routes.
    name: Box<str>,
    /// Empty for the unscoped routes, else `/accounts/{name}`.
    prefix: Box<str>,
    pub scope: Option<SessionScope>,
    pub cookie: SessionCookie,
    /// Serves `POST {prefix}/verify`.
    pub registers: bool,
    /// Serves `POST {prefix}/recovery`: the namespace has a service key, so
    /// its application can issue recovery links.
    pub recovers: bool,
    pub oidc_providers: Vec<String>,
    pub webauthn: Option<strongroom_core::config::PasskeyConfig>,
}

impl Account {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The namespace's grace for unverified identities; none when unscoped.
    pub fn grace(&self) -> UnverifiedGrace {
        self.scope.map_or(UnverifiedGrace::NONE, |scope| scope.unverified_grace)
    }
}

/// Without named accounts, one unscoped set; otherwise only namespaced sets.
pub(super) fn configure(config: &Config) -> Result<Box<[Account]>, InvalidHeaderValue> {
    if config.accounts.is_empty() {
        let cookie = SessionCookie::new(&config.cookies)?;
        return Ok(Box::new([Account {
            name: "".into(),
            prefix: "".into(),
            scope: None,
            cookie,
            registers: false,
            recovers: false,
            oidc_providers: Vec::new(),
            webauthn: None,
        }]));
    }
    config
        .accounts
        .iter()
        .map(|(name, account)| {
            let mut cookies = config.cookies.clone();
            cookies.name = format!("{}_{}", cookies.name, name);
            Ok(Account {
                name: name.into(),
                prefix: format!("/accounts/{name}").into(),
                scope: Some(account.scope()),
                cookie: SessionCookie::new(&cookies)?,
                registers: account.register,
                recovers: account.service_key_env.is_some(),
                oidc_providers: account.oidc_providers.clone(),
                webauthn: account.webauthn.clone(),
            })
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespacedBody<'a> {
    #[serde(borrow)]
    identity_kind: Cow<'a, str>,
    #[serde(borrow)]
    identity: Cow<'a, str>,
    #[serde(borrow)]
    password: Cow<'a, str>,
    #[serde(default)]
    device: Option<super::device::DeviceBody>,
}

impl<'a> LoginBody<'a> {
    pub(super) fn decode(bytes: &'a [u8], scope: Option<SessionScope>) -> Result<Self, ApiError> {
        let body = if let Some(scope) = scope {
            let body: NamespacedBody<'a> = decode(bytes)?;
            Self {
                org_id: scope.org_id,
                app_id: scope.app_id,
                identity_kind: body.identity_kind,
                identity: body.identity,
                password: body.password,
                device: body.device,
            }
        } else {
            decode(bytes)?
        };
        // PostgreSQL text cannot hold NUL; refuse here instead of failing in SQL.
        (!body.identity_kind.contains('\0') && !body.identity.contains('\0'))
            .ok_or(ApiError::INVALID_LOGIN)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests;
