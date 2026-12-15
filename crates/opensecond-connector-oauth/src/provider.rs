//! `OAuth2` provider endpoint metadata and preset constructors.

use std::collections::BTreeMap;
use std::fmt;

use url::Url;

use crate::error::OAuthError;

/// Configuration for a single `OAuth2` identity/resource provider.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthProviderConfig {
    /// Stable provider identifier (for example `"google"`, `"microsoft"`, `"slack"`).
    pub provider_id: String,
    /// Interactive browser authorization `URL`.
    pub authorize_url: String,
    /// Server-to-server token exchange and refresh `URL`.
    pub token_url: String,
    /// Optional token revocation `URL`.
    pub revoke_url: Option<String>,
    /// Public or confidential `OAuth2` client identifier.
    pub client_id: String,
    /// Optional confidential client secret (redacted in `Debug`).
    pub client_secret: Option<String>,
    /// Registered callback `URI`.
    pub redirect_uri: String,
    /// Default scopes requested if the caller does not override them.
    pub default_scopes: Vec<String>,
    /// Extra provider-specific authorization query parameters (for example `access_type=offline`).
    pub extra_auth_params: BTreeMap<String, String>,
    /// Seconds before `expires_at_utc` at which tokens are refreshed proactively.
    pub refresh_skew_secs: u64,
    /// `TTL` in seconds granted to distributed refresh locks.
    pub refresh_lock_ttl_secs: u64,
}

impl fmt::Debug for OAuthProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthProviderConfig")
            .field("provider_id", &self.provider_id)
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("revoke_url", &self.revoke_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("default_scopes", &self.default_scopes)
            .field("extra_auth_params", &self.extra_auth_params)
            .field("refresh_skew_secs", &self.refresh_skew_secs)
            .field("refresh_lock_ttl_secs", &self.refresh_lock_ttl_secs)
            .finish()
    }
}

impl OAuthProviderConfig {
    /// Constructs a generic `OAuth2` provider configuration with sensible refresh defaults.
    pub fn new(
        provider_id: impl Into<String>,
        authorize_url: impl Into<String>,
        token_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            authorize_url: authorize_url.into(),
            token_url: token_url.into(),
            revoke_url: None,
            client_id: client_id.into(),
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            default_scopes: Vec::new(),
            extra_auth_params: BTreeMap::new(),
            refresh_skew_secs: 120,
            refresh_lock_ttl_secs: 30,
        }
    }

    /// Preset configuration for Google `OAuth2` (`access_type=offline`, `prompt=consent`).
    pub fn google(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(
            "google",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            client_id,
            redirect_uri,
        )
        .with_client_secret(client_secret)
        .with_revoke_url("https://oauth2.googleapis.com/revoke")
        .with_default_scopes(scopes)
        .with_extra_auth_param("access_type", "offline")
        .with_extra_auth_param("include_granted_scopes", "true")
        .with_extra_auth_param("prompt", "consent")
    }

    /// Preset configuration for Microsoft identity platform (`common`, `organizations`, or tenant ID).
    pub fn microsoft(
        authority_tenant: &str,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let tenant = authority_tenant.trim().trim_matches('/');
        Self::new(
            "microsoft",
            format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"),
            format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"),
            client_id,
            redirect_uri,
        )
        .with_client_secret(client_secret)
        .with_default_scopes(scopes)
        .with_extra_auth_param("response_mode", "query")
    }

    /// Preset configuration for Slack `OAuth2` v2.
    pub fn slack(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(
            "slack",
            "https://slack.com/oauth/v2/authorize",
            "https://slack.com/api/oauth.v2.access",
            client_id,
            redirect_uri,
        )
        .with_client_secret(client_secret)
        .with_revoke_url("https://slack.com/api/auth.revoke")
        .with_default_scopes(scopes)
    }

    /// Attaches a confidential `client_secret`.
    #[must_use]
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Attaches an upstream token revocation endpoint `URL`.
    #[must_use]
    pub fn with_revoke_url(mut self, revoke_url: impl Into<String>) -> Self {
        self.revoke_url = Some(revoke_url.into());
        self
    }

    /// Replaces the default requested `OAuth` scopes.
    #[must_use]
    pub fn with_default_scopes(
        mut self,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.default_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Appends or overwrites an extra authorization query parameter.
    #[must_use]
    pub fn with_extra_auth_param(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.extra_auth_params.insert(key.into(), value.into());
        self
    }

    /// Overrides the proactive refresh lead window in seconds.
    #[must_use]
    pub const fn with_refresh_skew_secs(mut self, secs: u64) -> Self {
        self.refresh_skew_secs = secs;
        self
    }

    /// Overrides the distributed refresh lock `TTL` in seconds.
    #[must_use]
    pub const fn with_refresh_lock_ttl_secs(mut self, secs: u64) -> Self {
        self.refresh_lock_ttl_secs = secs;
        self
    }

    /// Validates that required identifiers and endpoint `URL`s are well-formed.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::InvalidConfig`] if `provider_id`, `client_id`, or any
    /// endpoint `URL` is blank or invalid.
    pub fn validate(&self) -> Result<(), OAuthError> {
        if self.provider_id.trim().is_empty() {
            return Err(OAuthError::InvalidConfig(
                "provider_id must not be empty".to_owned(),
            ));
        }
        if self.client_id.trim().is_empty() {
            return Err(OAuthError::InvalidConfig(
                "client_id must not be empty".to_owned(),
            ));
        }
        validate_url("authorize_url", &self.authorize_url)?;
        validate_url("token_url", &self.token_url)?;
        validate_url("redirect_uri", &self.redirect_uri)?;
        if let Some(revoke_url) = &self.revoke_url {
            validate_url("revoke_url", revoke_url)?;
        }
        Ok(())
    }
}

fn validate_url(name: &str, raw: &str) -> Result<(), OAuthError> {
    Url::parse(raw)
        .map(|_| ())
        .map_err(|err| OAuthError::InvalidConfig(format!("invalid `{name}` URL: {err}")))
}
