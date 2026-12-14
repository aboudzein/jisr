//! # `jisr-postgres`
//!
//! **Multi-pod `PostgreSQL` persistence adapter** implementing
//! [`jisr_core::StateStore`], [`jisr_core::EventSink`], and
//! [`jisr_oauth::OAuthTokenStore`] with configurable schema isolation and
//! `FOR UPDATE SKIP LOCKED` lease fencing.

pub mod config;
mod schema;
pub mod store;

pub use config::{PostgresConfig, validate_schema_name};
pub use store::PostgresStore;
