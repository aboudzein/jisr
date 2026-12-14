//! Typed error definitions for `jisr-google-calendar`.

use thiserror::Error;

/// Failure constructing or configuring [`crate::GoogleCalendarConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GoogleCalendarError {
    /// Connector configuration failed validation.
    #[error("invalid Google Calendar connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize Google Calendar HTTP client: {0}")]
    HttpClient(String),
}
