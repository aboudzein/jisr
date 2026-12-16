//! Typed errors returned by `opensecond-connector-oauth` configuration, crypto, store, and token operations.

use opensecond_connector_core::{ConnectorError, SecretError, TenantKey};
use thiserror::Error;

/// Failure returned by [`crate::OAuthManager`], [`crate::SecretCipher`], or [`crate::OAuthTokenStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OAuthError {
    /// Provider or manager configuration failed validation.
    #[error("invalid OAuth configuration: {0}")]
    InvalidConfig(String),
    /// Unknown provider ID or malformed authorization state.
    #[error("invalid OAuth state or unknown provider: {0}")]
    InvalidState(String),
    /// Authorization code exchange failed at the upstream token endpoint.
    #[error("OAuth authorization code exchange failed: {0}")]
    TokenExchange(String),
    /// Temporary upstream or transport error while refreshing an access token.
    #[error("OAuth token refresh failed: {0}")]
    RefreshFailed(String),
    /// Refresh grant was rejected or revoked; interactive re-authentication is required.
    #[error("OAuth re-authentication required: {0}")]
    ReauthRequired(String),
    /// Encryption or decryption of a sealed token envelope failed.
    #[error("token cipher error: {0}")]
    Cipher(String),
    /// Persistent token store error.
    #[error("OAuth store error: {0}")]
    Store(String),
    /// Another worker replica currently holds the refresh lock for `tenant`.
    #[error("OAuth refresh lock busy for `{0}`")]
    LockBusy(TenantKey),
    /// Transport-level `HTTP` error communicating with the provider.
    #[error("OAuth HTTP error: {0}")]
    Http(String),
    /// A metadata, issuer, or registration `URL` violated the `HTTPS` / `SSRF` policy.
    #[error("insecure OAuth URL: {0}")]
    InsecureUrl(String),
    /// Authorization metadata discovery failed or returned invalid metadata.
    #[error("OAuth metadata discovery failed: {0}")]
    Discovery(String),
    /// Dynamic Client Registration was rejected or returned an invalid response.
    #[error("OAuth dynamic client registration failed: {0}")]
    Registration(String),
    /// No `OAuth` record exists for `tenant`.
    #[error("no OAuth credentials stored for `{0}`")]
    NotFound(TenantKey),
}

impl OAuthError {
    /// Maps this error into a [`opensecond_connector_core::SecretError`] for [`opensecond_connector_core::SecretStore`] adapters.
    pub fn into_secret_error(&self, tenant: &TenantKey, key: &str) -> SecretError {
        match self {
            Self::NotFound(_) => SecretError::NotFound {
                tenant: tenant.clone(),
                key: key.to_owned(),
            },
            other => SecretError::Backend(other.to_string()),
        }
    }

    /// Maps this error into a typed [`opensecond_connector_core::ConnectorError`] with retry classification.
    pub fn into_connector_error(&self) -> ConnectorError {
        match self {
            Self::NotFound(_) | Self::ReauthRequired(_) => {
                ConnectorError::auth_expired(self.to_string())
            }
            Self::InvalidConfig(_)
            | Self::InvalidState(_)
            | Self::InsecureUrl(_)
            | Self::Registration(_) => ConnectorError::fatal(self.to_string()),
            Self::TokenExchange(_)
            | Self::RefreshFailed(_)
            | Self::Cipher(_)
            | Self::Store(_)
            | Self::LockBusy(_)
            | Self::Http(_)
            | Self::Discovery(_) => ConnectorError::transient(self.to_string()),
        }
    }
}
