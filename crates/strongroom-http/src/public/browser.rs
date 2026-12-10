//! Allowlisted-origin CORS and custom-header protection for authentication mutations.
//! The intent header is not an authentication credential or a secret CSRF token.

use super::response::ApiError;
use rama::http::header;
use rama::http::service::web::response::IntoResponse;
use rama::http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use strongroom_core::config::{BrowserConfig, BrowserOrigin};

pub(super) const INTENT_HEADER: &str = "x-strongroom-request";
/// Seconds a browser may reuse a preflight answer (Chromium caps it at 7200).
const PREFLIGHT_MAX_AGE: &str = "600";

#[derive(Debug)]
pub(super) struct BrowserPolicy {
    origins: Box<[BrowserOrigin]>,
}

#[derive(Debug)]
pub(super) struct OriginPermit {
    origin: Option<HeaderValue>,
}

impl BrowserPolicy {
    pub fn new(config: &BrowserConfig) -> Self {
        Self { origins: config.allowed_origins.clone().into_boxed_slice() }
    }

    fn allows(&self, origin: &HeaderValue) -> bool {
        origin
            .to_str()
            .is_ok_and(|origin| self.origins.iter().any(|allowed| allowed.matches(origin)))
    }

    pub fn check(&self, headers: &HeaderMap, mutation: bool) -> Result<OriginPermit, ApiError> {
        let origin = one(headers, "origin")?;
        let origin = match origin {
            Some(origin) if self.allows(origin) => Some(origin.clone()),
            Some(_) => return Err(ApiError::FORBIDDEN),
            None => {
                let fetch = one(headers, "sec-fetch-site")?;
                if fetch.is_some_and(|site| mutation || site == "cross-site") {
                    return Err(ApiError::FORBIDDEN);
                }
                None
            }
        };
        Ok(OriginPermit { origin })
    }

    pub fn intent(headers: &HeaderMap) -> Result<(), ApiError> {
        if one(headers, INTENT_HEADER)?.is_some_and(|value| value == "1") {
            Ok(())
        } else {
            Err(ApiError::FORBIDDEN)
        }
    }

    /// Answers a preflight for a route whose only method is `expected`.
    pub fn preflight(&self, req: &Request, expected: &'static str) -> Result<Response, ApiError> {
        let permit = self.check(req.headers(), false)?;
        if permit.origin.is_none() {
            return Err(ApiError::FORBIDDEN);
        }
        let method =
            one(req.headers(), "access-control-request-method")?.ok_or(ApiError::FORBIDDEN)?;
        if method != expected {
            return Err(ApiError::FORBIDDEN);
        }
        let requested = one(req.headers(), "access-control-request-headers")?
            .map(HeaderValue::to_str)
            .transpose()
            .map_err(|_| ApiError::FORBIDDEN)?
            .unwrap_or("");
        let mut intent = false;
        for field in requested.split(',').filter(|field| !field.is_empty()) {
            let field = field.trim();
            if field.eq_ignore_ascii_case(INTENT_HEADER) {
                intent = true;
            } else if !field.eq_ignore_ascii_case("content-type")
                && !field.eq_ignore_ascii_case("authorization")
            {
                return Err(ApiError::FORBIDDEN);
            }
        }
        if expected != "GET" && !intent {
            return Err(ApiError::FORBIDDEN);
        }
        let mut response = permit.decorate(StatusCode::NO_CONTENT.into_response());
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static(expected));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, authorization, x-strongroom-request"),
        );
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static(PREFLIGHT_MAX_AGE));
        headers.append(
            header::VARY,
            HeaderValue::from_static(
                "Access-Control-Request-Method, Access-Control-Request-Headers",
            ),
        );
        Ok(response)
    }
}

impl OriginPermit {
    pub fn decorate(self, mut response: Response) -> Response {
        let headers = response.headers_mut();
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(origin) = self.origin {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            headers
                .insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));
        }
        response
    }
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>, ApiError> {
    if headers.get_all(name).iter().count() > 1 {
        Err(ApiError::FORBIDDEN)
    } else {
        Ok(headers.get(name))
    }
}

#[cfg(test)]
mod tests;
