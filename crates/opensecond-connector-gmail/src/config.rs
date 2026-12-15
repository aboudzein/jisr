//! Configuration and declarative manifest for `opensecond-connector-gmail`.

use std::collections::BTreeMap;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey};

use crate::error::GmailError;

/// Canonical source identifier stamped onto emitted Gmail [`opensecond_connector_core::SignalEvent`] items.
pub const GMAIL_SOURCE: &str = "gmail";

/// Default Gmail `REST` `API` base `URL`.
pub const DEFAULT_API_BASE_URL: &str = "https://gmail.googleapis.com/gmail/v1";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the tenant's `OAuth` bearer token.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "oauth_access_token";

/// Default `HTTP` timeout per request in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default maximum message list count during initial backfill.
pub const DEFAULT_INITIAL_MAX_RESULTS: u32 = 25;

/// Default `User-Agent` header sent on Gmail `API` requests.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-gmail/0.1";

/// Returns the declarative onboarding manifest for Gmail.
pub fn gmail_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        GMAIL_SOURCE,
        "Gmail",
        "Incremental Gmail History API sync, Pub/Sub watch lifecycle, and MIME send bridge",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities::full())
    .with_setup_steps([
        "Connect Gmail via Google OAuth2 authorization",
        "Grant gmail.readonly, gmail.modify, and gmail.send scopes",
        "Optionally configure a Cloud Pub/Sub topic for instant push hints",
    ])
}

/// Per-tenant Gmail synchronization and watch settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmailTargetConfig {
    /// Mailbox email address override (`None` discovers it from `/users/me/profile`).
    pub account_email: Option<String>,
    /// Label `ID`s included in initial backfill and inbox watch filters (default `["INBOX"]`).
    pub label_ids: Vec<String>,
    /// Optional Google Cloud `Pub/Sub` topic name for `users.watch` push notifications.
    pub pubsub_topic: Option<String>,
    /// Page size cap during initial backfill pulls (clamped to `1..=100`).
    pub initial_max_results: u32,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the `OAuth` access token.
    pub token_secret_key: String,
}

impl Default for GmailTargetConfig {
    fn default() -> Self {
        Self {
            account_email: None,
            label_ids: vec!["INBOX".to_owned()],
            pubsub_topic: None,
            initial_max_results: DEFAULT_INITIAL_MAX_RESULTS,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
        }
    }
}

impl GmailTargetConfig {
    /// Creates a default Gmail target configuration filtering on `INBOX`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the fallback mailbox email label.
    #[must_use]
    pub fn with_account_email(mut self, email: impl Into<String>) -> Self {
        self.account_email = Some(email.into());
        self
    }

    /// Replaces the watched/synced label `ID`s.
    #[must_use]
    pub fn with_label_ids<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.label_ids = labels.into_iter().map(Into::into).collect();
        self
    }

    /// Configures the Cloud `Pub/Sub` topic name for `users.watch`.
    #[must_use]
    pub fn with_pubsub_topic(mut self, topic: impl Into<String>) -> Self {
        self.pubsub_topic = Some(topic.into());
        self
    }

    /// Overrides the maximum backfill messages fetched in one pull turn.
    #[must_use]
    pub const fn with_initial_max_results(mut self, max_results: u32) -> Self {
        self.initial_max_results = max_results;
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for `OAuth` bearer tokens.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Validates this target configuration.
    ///
    /// # Errors
    ///
    /// Returns [`GmailError::InvalidConfig`] if `token_secret_key` or `initial_max_results` is invalid.
    pub fn validate(&self) -> Result<(), GmailError> {
        if self.token_secret_key.trim().is_empty() {
            return Err(GmailError::InvalidConfig(
                "token_secret_key must not be empty".to_owned(),
            ));
        }
        if self.initial_max_results == 0 || self.initial_max_results > 500 {
            return Err(GmailError::InvalidConfig(
                "initial_max_results must be within 1..=500".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::GmailConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmailConnectorConfig {
    /// Gmail `REST` `API` base `URL` (override for local tests or custom proxies).
    pub api_base_url: String,
    /// `HTTP` request timeout in seconds.
    pub request_timeout_secs: u64,
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Optional fallback target configuration applied to unbound tenants.
    pub default_target: Option<GmailTargetConfig>,
    /// Per-tenant target overrides.
    pub targets: BTreeMap<TenantKey, GmailTargetConfig>,
}

impl Default for GmailConnectorConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_target: Some(GmailTargetConfig::default()),
            targets: BTreeMap::new(),
        }
    }
}

impl GmailConnectorConfig {
    /// Constructs a [`GmailConnectorConfig`] with standard Google Gmail `REST` defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the base `API` `URL`.
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    /// Overrides the default target configuration.
    #[must_use]
    pub fn with_default_target(mut self, target: GmailTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds an explicit tenant target configuration.
    #[must_use]
    pub fn with_tenant_target(mut self, tenant: TenantKey, target: GmailTargetConfig) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates connector-level and per-target configuration.
    ///
    /// # Errors
    ///
    /// Returns [`GmailError::InvalidConfig`] on invalid URLs, timeouts, or tenant configs.
    pub fn validate(&self) -> Result<(), GmailError> {
        if self.api_base_url.trim().is_empty() {
            return Err(GmailError::InvalidConfig(
                "api_base_url must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(GmailError::InvalidConfig(
                "request_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| GmailError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}
