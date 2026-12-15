//! Typed error definitions for `opensecond-connector-gmail` configuration and `Pub/Sub` webhook parsing.

use thiserror::Error;

/// Failure constructing or configuring [`crate::GmailConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GmailError {
    /// Connector configuration failed validation.
    #[error("invalid Gmail connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize Gmail HTTP client: {0}")]
    HttpClient(String),
    /// Cloud `Pub/Sub` push notification payload was malformed.
    #[error("invalid Gmail Pub/Sub payload: {0}")]
    InvalidWebhookPayload(String),
}
