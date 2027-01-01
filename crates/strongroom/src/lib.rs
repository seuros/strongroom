//! The Strongroom client SDK: what an application needs to use Strongroom,
//! and to serve OAuth 2.1 while Strongroom keeps the grants.
//!
//! It never links the kernel, a database driver or password hashing (CI checks
//! the dependency tree), so `strongroom-core` itself depends on it, without
//! features, for the shared rules.
//!
//! | Module | Feature | What |
//! | --- | --- | --- |
//! | [`client_id`], [`redirect`], [`pkce`], [`resource`], [`scope`], [`secret`] | always | The shared rules, pure functions both sides apply |
//! | `client` | `client` (default) | The typed service-API client, over a pluggable transport |
//! | `public` | `client` (default) | The typed client for what a member does: sign-in, the session, second factors, passkeys, providers |
//! | `oauth` | `oauth` (default) | The framework-neutral OAuth 2.1 adapter: discovery, registration, authorization, transactions, tokens, bearer challenges |
//! | `jwt` | `jwt` | Offline verification of audience tokens against the published JWK set |
//! | `routes` | `rama` | rama routes for the OAuth endpoints and a bearer-introspection service |
//!
//! A protected resource, in a few lines:
//!
//! ```no_run
//! # #[cfg(feature = "oauth")]
//! # async fn handle(authorization: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
//! use strongroom::client::{ServiceClient, ServiceKey};
//! use strongroom::oauth::bearer;
//!
//! let key = ServiceKey::new(std::env::var("STRONGROOM_USERS_SERVICE_KEY")?)?;
//! let client = ServiceClient::new("http://127.0.0.1:8082", "users", key)?;
//! // `authorization`: the request's Authorization header values.
//! match bearer::protect(&client, "https://rog.usaid.com/mcp", authorization, Some("mcp")).await {
//!     Ok(active) => println!("member {}", active.user_id()),
//!     Err(answer) => println!("answer {} with its WWW-Authenticate", answer.status),
//! }
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "client")]
pub mod client;
pub mod client_id;
#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "client")]
pub mod login;
#[cfg(feature = "oauth")]
pub mod oauth;
pub mod pkce;
#[cfg(feature = "client")]
pub mod public;
pub mod redirect;
pub mod resource;
#[cfg(feature = "rama")]
pub mod routes;
pub mod scope;
pub mod secret;

/// Every byte a visible ASCII character: no space, control or non-ASCII byte.
fn visible_ascii(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_graphic())
}
