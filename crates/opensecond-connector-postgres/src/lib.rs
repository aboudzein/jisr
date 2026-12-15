//! # `opensecond-connector-postgres`
//!
//! **Multi-pod `PostgreSQL` persistence adapter** implementing
//! [`opensecond_connector_core::StateStore`], [`opensecond_connector_core::EventSink`], and
//! [`opensecond_connector_oauth::OAuthTokenStore`] with configurable schema isolation and
//! `FOR UPDATE SKIP LOCKED` lease fencing.

pub mod config;
mod schema;
pub mod store;

pub use config::{PostgresConfig, validate_schema_name};
pub use store::PostgresStore;
