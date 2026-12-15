//! Configuration and declarative manifest for `opensecond-connector-slack`.

use std::collections::BTreeMap;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey};

use crate::error::SlackError;

/// Canonical source identifier stamped onto Slack [`opensecond_connector_core::SignalEvent`] items.
pub const SLACK_SOURCE: &str = "slack";

/// Default Slack Web `API` base `URL`.
pub const DEFAULT_API_BASE_URL: &str = "https://slack.com/api";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the bot/user `OAuth` bearer token.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "oauth_access_token";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the app signing secret for webhook validation.
pub const DEFAULT_SIGNING_SECRET_KEY: &str = "slack_signing_secret";

/// Default `HTTP` timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default maximum messages requested per `conversations.history` call.
pub const DEFAULT_HISTORY_LIMIT: u32 = 100;

/// Default maximum timestamp drift allowed for Slack `v0` webhook replay protection.
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;

/// Default `User-Agent` header.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-slack/0.1";

/// Returns the declarative onboarding manifest for Slack.
pub fn slack_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        SLACK_SOURCE,
        "Slack",
        "Slack Events API webhooks, Conversations history/replies backfill, and Web API messaging",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities::full())
    .with_setup_steps([
        "Install Slack app into your workspace via OAuth2",
        "Grant channels:history, groups:history, im:history, and chat:write scopes",
        "Subscribe Events API endpoint to message events",
    ])
}

/// Per-tenant Slack workspace and channel synchronization settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlackTargetConfig {
    /// Slack team/workspace identifier (for example `"T012345"`).
    pub workspace_id: String,
    /// Ordered Slack channel `ID`s to backfill and poll incrementally.
    pub channel_ids: Vec<String>,
    /// When `true`, fetches `conversations.replies` for parent messages that have thread replies.
    pub include_replies: bool,
    /// Maximum messages requested per page (`1..=1000`).
    pub history_limit: u32,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the `OAuth` bearer token.
    pub token_secret_key: String,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the Events `API` signing secret.
    pub signing_secret_key: String,
}

impl SlackTargetConfig {
    /// Creates a Slack target configuration monitoring `workspace_id` and `channel_ids`.
    pub fn new(
        workspace_id: impl Into<String>,
        channel_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            channel_ids: channel_ids.into_iter().map(Into::into).collect(),
            include_replies: true,
            history_limit: DEFAULT_HISTORY_LIMIT,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
            signing_secret_key: DEFAULT_SIGNING_SECRET_KEY.to_owned(),
        }
    }

    /// Enables or disables hydrating thread replies via `conversations.replies`.
    #[must_use]
    pub const fn with_include_replies(mut self, include: bool) -> Self {
        self.include_replies = include;
        self
    }

    /// Overrides the per-page `limit` parameter (`1..=1000`).
    #[must_use]
    pub const fn with_history_limit(mut self, limit: u32) -> Self {
        self.history_limit = limit;
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for `OAuth` bearer tokens.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for webhook signing secrets.
    #[must_use]
    pub fn with_signing_secret_key(mut self, key: impl Into<String>) -> Self {
        self.signing_secret_key = key.into();
        self
    }

    /// Validates this target configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SlackError::InvalidConfig`] if required keys or `history_limit` are invalid.
    pub fn validate(&self) -> Result<(), SlackError> {
        if self.workspace_id.trim().is_empty() {
            return Err(SlackError::InvalidConfig(
                "workspace_id must not be empty".to_owned(),
            ));
        }
        if self.token_secret_key.trim().is_empty() || self.signing_secret_key.trim().is_empty() {
            return Err(SlackError::InvalidConfig(
                "secret keys must not be empty".to_owned(),
            ));
        }
        if self.history_limit == 0 || self.history_limit > 1000 {
            return Err(SlackError::InvalidConfig(
                "history_limit must be within 1..=1000".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::SlackConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlackConnectorConfig {
    /// Slack Web `API` base `URL`.
    pub api_base_url: String,
    /// `HTTP` request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Maximum age allowed for webhook timestamps in seconds.
    pub replay_window_secs: u64,
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Optional fallback target configuration.
    pub default_target: Option<SlackTargetConfig>,
    /// Per-tenant target overrides.
    pub targets: BTreeMap<TenantKey, SlackTargetConfig>,
}

impl Default for SlackConnectorConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_target: None,
            targets: BTreeMap::new(),
        }
    }
}

impl SlackConnectorConfig {
    /// Creates a [`SlackConnectorConfig`] targeting `https://slack.com/api`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the Slack Web `API` base `URL`.
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    /// Sets the fallback target configuration.
    #[must_use]
    pub fn with_default_target(mut self, target: SlackTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds a per-tenant target configuration.
    #[must_use]
    pub fn with_tenant_target(mut self, tenant: TenantKey, target: SlackTargetConfig) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates connector-level and per-target configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SlackError::InvalidConfig`] on invalid settings.
    pub fn validate(&self) -> Result<(), SlackError> {
        if self.api_base_url.trim().is_empty() {
            return Err(SlackError::InvalidConfig(
                "api_base_url must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(SlackError::InvalidConfig(
                "request_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| SlackError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}
