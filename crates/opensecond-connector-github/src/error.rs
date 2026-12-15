//! Typed configuration, HTTP client, and webhook errors for `opensecond-connector-github`.

use opensecond_connector_core::{CoreError, SecretError, SinkError, StoreError};
use thiserror::Error;

/// Failure constructing or configuring a [`GitHubConnector`](crate::GitHubConnector).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GitHubError {
    /// Provided connector or target configuration failed validation.
    #[error("invalid GitHub connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying HTTP client failed.
    #[error("failed to initialize GitHub HTTP client: {0}")]
    HttpClient(String),
}

/// Failure verifying or normalizing an inbound GitHub webhook request.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebhookError {
    /// Configured webhook signing secret was empty.
    #[error("webhook signing secret must not be empty")]
    EmptySecret,
    /// Incoming request lacked the `X-Hub-Signature-256` header.
    #[error("missing X-Hub-Signature-256 header")]
    MissingSignature,
    /// Incoming `X-Hub-Signature-256` header did not match `sha256=<64-hex-chars>`.
    #[error("malformed X-Hub-Signature-256 header")]
    MalformedSignature,
    /// Constant-time HMAC-SHA256 verification failed for the payload body.
    #[error("X-Hub-Signature-256 signature mismatch")]
    SignatureMismatch,
    /// Incoming request lacked the `X-GitHub-Event` header.
    #[error("missing X-GitHub-Event header")]
    MissingEventHeader,
    /// Webhook JSON body could not be parsed or missed required fields.
    #[error("invalid GitHub webhook payload: {0}")]
    InvalidPayload(String),
    /// Normalized event or tenant violated core validation invariants.
    #[error(transparent)]
    Validation(#[from] CoreError),
}

/// Failure verifying, normalizing, deduplicating, or persisting a webhook delivery.
#[derive(Debug, Error)]
pub enum WebhookIngestError {
    /// Signature verification or payload normalization failed.
    #[error(transparent)]
    Webhook(#[from] WebhookError),
    /// Reading the tenant's webhook signing secret from [`SecretStore`](opensecond_connector_core::SecretStore) failed.
    #[error(transparent)]
    Secret(#[from] SecretError),
    /// Deduplication lookup or `mark_seen` persistence failed in [`StateStore`](opensecond_connector_core::StateStore).
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Downstream delivery failed in [`EventSink`](opensecond_connector_core::EventSink).
    #[error(transparent)]
    Sink(#[from] SinkError),
}
