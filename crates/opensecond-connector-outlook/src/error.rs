//! Typed error definitions for `opensecond-connector-outlook`.

use thiserror::Error;

/// Failure constructing, configuring, or verifying webhooks for [`crate::OutlookConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OutlookError {
    /// Connector configuration failed validation.
    #[error("invalid Outlook connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize Outlook HTTP client: {0}")]
    HttpClient(String),
    /// Incoming Graph webhook payload or `clientState` failed validation.
    #[error("invalid Microsoft Graph webhook notification: {0}")]
    InvalidWebhook(String),
}
