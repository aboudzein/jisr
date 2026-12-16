//! Typed error definitions for `opensecond-connector-google-drive`.

use thiserror::Error;

/// Failure constructing or configuring [`crate::GoogleDriveConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GoogleDriveError {
    /// Connector configuration failed validation.
    #[error("invalid Google Drive connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize Google Drive HTTP client: {0}")]
    HttpClient(String),
}
