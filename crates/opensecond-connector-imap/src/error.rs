//! Typed error definitions for `opensecond-connector-imap`.

use thiserror::Error;

/// Failure constructing or configuring [`crate::ImapConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ImapError {
    /// Connector or tenant configuration failed validation.
    #[error("invalid IMAP connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the `TLS` client configuration failed.
    #[error("failed to initialize TLS for the IMAP/SMTP transport: {0}")]
    Tls(String),
}
