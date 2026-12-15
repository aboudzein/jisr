//! Typed error definitions for `opensecond-connector-slack`.

use thiserror::Error;

/// Failure constructing, configuring, or verifying webhooks for [`crate::SlackConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlackError {
    /// Connector configuration failed validation.
    #[error("invalid Slack connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize Slack HTTP client: {0}")]
    HttpClient(String),
    /// Incoming Slack webhook signature, timestamp replay window, or payload failed checks.
    #[error("invalid Slack webhook request: {0}")]
    InvalidWebhook(String),
}
