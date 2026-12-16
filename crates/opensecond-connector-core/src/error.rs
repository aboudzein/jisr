//! Typed error contracts across core validation, connectors, stores, secrets, and sinks.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sync::RetryDirective;
use crate::tenant::TenantKey;

/// Validation error returned by pure domain constructors and invariant checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// A required identifier or text field was empty or whitespace-only.
    #[error("required field `{0}` must not be empty")]
    EmptyField(&'static str),
    /// A field held a value that violates a documented invariant.
    #[error("invalid field `{field}`: {reason}")]
    InvalidField {
        /// Dotted field path (for example `"manifest.action_groups"`).
        field: &'static str,
        /// Static explanation of the violated invariant.
        reason: &'static str,
    },
}

/// Failure reported by an [`IngestConnector`](crate::IngestConnector) or
/// [`ActionConnector`](crate::ActionConnector).
///
/// Pairing an explicit [`RetryDirective`] with a diagnostic message ensures the
/// runtime never has to string-match upstream error messages to decide whether
/// to wait for a `429 Retry-After` window, back off exponentially, or mark a
/// connection `Down` for re-authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorError {
    /// Machine-readable instruction telling the runtime how to respond.
    pub directive: RetryDirective,
    /// Human-readable diagnostic message safe to persist on `ConnectionHealth`.
    pub message: String,
}

impl ConnectorError {
    /// Creates a connector error with an explicit [`RetryDirective`] and message.
    pub fn new(directive: RetryDirective, message: impl Into<String>) -> Self {
        Self {
            directive,
            message: message.into(),
        }
    }

    /// Upstream returned HTTP 429 or an equivalent rate-limit window.
    pub fn rate_limited(retry_after_secs: u64, message: impl Into<String>) -> Self {
        Self::new(RetryDirective::RateLimited { retry_after_secs }, message)
    }

    /// Temporary network, timeout, or upstream `5xx` error suitable for backoff retry.
    pub fn transient(message: impl Into<String>) -> Self {
        Self::new(RetryDirective::Transient, message)
    }

    /// Credentials or local permissions were revoked or expired; user action required.
    pub fn auth_expired(message: impl Into<String>) -> Self {
        Self::new(RetryDirective::AuthExpired, message)
    }

    /// Non-retryable configuration or protocol failure.
    pub fn fatal(message: impl Into<String>) -> Self {
        Self::new(RetryDirective::Fatal, message)
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.directive, self.message)
    }
}

impl std::error::Error for ConnectorError {}

/// Failure returned by a [`StateStore`](crate::StateStore) implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// Underlying database or storage engine failure.
    #[error("state store backend error: {0}")]
    Backend(String),
    /// A worker attempted to renew or commit under a stale or expired lease token.
    #[error("lease lost for `{tenant}` (expected fencing token {expected_token})")]
    LeaseLost {
        /// Tenant whose lease was lost or superseded.
        tenant: TenantKey,
        /// Fencing token the caller expected to still hold.
        expected_token: u64,
    },
    /// Failed to serialize or deserialize persisted state.
    #[error("state store serialization error: {0}")]
    Serialization(String),
    /// No [`ConnectionMeta`](crate::ConnectionMeta) is registered for the tenant.
    #[error("no connection registered for `{0}`")]
    ConnectionNotFound(TenantKey),
    /// Input record failed pure domain validation before persistence.
    #[error(transparent)]
    Validation(#[from] CoreError),
}

/// Failure returned by a [`SecretStore`](crate::SecretStore) implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretError {
    /// No secret exists for `(tenant, key)`.
    #[error("secret `{key}` not found for `{tenant}`")]
    NotFound {
        /// Tenant that owns the requested credential.
        tenant: TenantKey,
        /// Logical secret key name (for example `"oauth_refresh_token"`).
        key: String,
    },
    /// Underlying keychain, vault, or encrypted storage failure.
    #[error("secret store backend error: {0}")]
    Backend(String),
}

/// Failure returned by an [`EventSink`](crate::EventSink) implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SinkError {
    /// Downstream database, queue, or memory pipeline failed transiently or permanently.
    #[error("event sink backend error: {0}")]
    Backend(String),
    /// Downstream explicitly rejected an event payload as invalid.
    #[error("event sink rejected batch: {0}")]
    Rejected(String),
}
