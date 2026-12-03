//! Strongroom: a Postgres-first authentication kernel.
//!
//! Configuration, schema bootstrap, entity state machines and the password/session
//! flows. Transport adapters (HTTP) live in separate crates.

pub mod auth;
pub mod config;
pub mod db;
pub mod domain;
pub mod error;
pub mod machines;
mod redacted;

pub use error::{AuthError, Error};
