//! Configuration and declarative manifest for `opensecond-connector-outlook`.

use std::collections::BTreeMap;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey};

use crate::error::OutlookError;

/// Canonical source identifier stamped onto Outlook [`opensecond_connector_core::SignalEvent`] items.
pub const OUTLOOK_SOURCE: &str = "outlook";

/// Default Microsoft Graph `REST` base `URL`.
pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the `OAuth` access token.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "oauth_access_token";

/// Default `HTTP` request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default Graph mail subscription lifetime in seconds (just under the 3-day Graph maximum).
pub const DEFAULT_SUBSCRIPTION_TTL_SECS: u64 = 252_000;

/// Maximum attachment byte size sent inline without opening a Graph upload session.
pub const INLINE_ATTACHMENT_MAX_BYTES: usize = 3_000_000;

/// Graph upload session chunk size (`12 * 320 KiB = 3,932,160` bytes).
pub const UPLOAD_CHUNK_BYTES: usize = 3_932_160;

/// Default `User-Agent` header.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-outlook/0.1";

/// Returns the declarative onboarding manifest for Microsoft Outlook.
pub fn outlook_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        OUTLOOK_SOURCE,
        "Outlook",
        "Microsoft Graph incremental mail & calendar delta sync, subscription watches, and idempotent send",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities::full())
    .with_setup_steps([
        "Connect Microsoft account via OAuth2 authorization",
        "Grant Mail.ReadWrite, Mail.Send, and Calendars.ReadWrite permissions",
        "Configure Graph webhook notificationUrl for instant push hints",
    ])
}

/// Per-tenant target settings for Outlook Mail & Calendar synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlookTargetConfig {
    /// Mailbox email override (`None` resolves `/me`).
    pub mailbox_email: Option<String>,
    /// Target mail folder `ID` or well-known name (default `"Inbox"`).
    pub mail_folder: String,
    /// When `true`, also delta-polls `calendarView` events alongside mail.
    pub include_calendar: bool,
    /// Webhook `HTTPS` callback `URL` registered on Graph `/subscriptions`.
    pub notification_url: Option<String>,
    /// Shared `clientState` secret checked with constant-time comparison on incoming notifications.
    pub client_state: Option<String>,
    /// Graph resource path monitored by `/subscriptions` (default `"me/mailFolders('Inbox')/messages"`).
    pub subscription_resource: String,
    /// Subscription expiration lifetime in seconds (default `252_000`).
    pub subscription_ttl_secs: u64,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the `OAuth` bearer token.
    pub token_secret_key: String,
}

impl Default for OutlookTargetConfig {
    fn default() -> Self {
        Self {
            mailbox_email: None,
            mail_folder: "Inbox".to_owned(),
            include_calendar: false,
            notification_url: None,
            client_state: None,
            subscription_resource: "me/mailFolders('Inbox')/messages".to_owned(),
            subscription_ttl_secs: DEFAULT_SUBSCRIPTION_TTL_SECS,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
        }
    }
}

impl OutlookTargetConfig {
    /// Creates a default Outlook target monitoring `"Inbox"`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a known mailbox email address for outbound `Message-ID` domains and fallback identity.
    #[must_use]
    pub fn with_mailbox_email(mut self, email: impl Into<String>) -> Self {
        self.mailbox_email = Some(email.into());
        self
    }

    /// Sets the target mail folder name or `ID`.
    #[must_use]
    pub fn with_mail_folder(mut self, folder: impl Into<String>) -> Self {
        self.mail_folder = folder.into();
        self
    }

    /// Enables or disables calendar event ingestion alongside mail.
    #[must_use]
    pub const fn with_include_calendar(mut self, include: bool) -> Self {
        self.include_calendar = include;
        self
    }

    /// Configures webhook `notificationUrl` and optional `clientState` secret for `WatchConnector`.
    #[must_use]
    pub fn with_webhook(
        mut self,
        notification_url: impl Into<String>,
        client_state: Option<String>,
    ) -> Self {
        self.notification_url = Some(notification_url.into());
        self.client_state = client_state;
        self
    }

    /// Overrides the Graph subscription resource path.
    #[must_use]
    pub fn with_subscription_resource(mut self, resource: impl Into<String>) -> Self {
        self.subscription_resource = resource.into();
        self
    }

    /// Overrides the subscription lifetime in seconds.
    #[must_use]
    pub const fn with_subscription_ttl_secs(mut self, secs: u64) -> Self {
        self.subscription_ttl_secs = secs;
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
    /// Returns [`OutlookError::InvalidConfig`] if `mail_folder`, `token_secret_key`,
    /// `subscription_resource`, or `subscription_ttl_secs` is blank/zero.
    pub fn validate(&self) -> Result<(), OutlookError> {
        if self.mail_folder.trim().is_empty() {
            return Err(OutlookError::InvalidConfig(
                "mail_folder must not be empty".to_owned(),
            ));
        }
        if self.token_secret_key.trim().is_empty() {
            return Err(OutlookError::InvalidConfig(
                "token_secret_key must not be empty".to_owned(),
            ));
        }
        if self.subscription_resource.trim().is_empty() {
            return Err(OutlookError::InvalidConfig(
                "subscription_resource must not be empty".to_owned(),
            ));
        }
        if self.subscription_ttl_secs == 0 {
            return Err(OutlookError::InvalidConfig(
                "subscription_ttl_secs must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::OutlookConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlookConnectorConfig {
    /// Microsoft Graph `REST` base `URL`.
    pub graph_base_url: String,
    /// `HTTP` request timeout in seconds.
    pub request_timeout_secs: u64,
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Optional fallback target configuration.
    pub default_target: Option<OutlookTargetConfig>,
    /// Per-tenant target overrides.
    pub targets: BTreeMap<TenantKey, OutlookTargetConfig>,
}

impl Default for OutlookConnectorConfig {
    fn default() -> Self {
        Self {
            graph_base_url: DEFAULT_GRAPH_BASE_URL.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_target: Some(OutlookTargetConfig::default()),
            targets: BTreeMap::new(),
        }
    }
}

impl OutlookConnectorConfig {
    /// Constructs an [`OutlookConnectorConfig`] with default Microsoft Graph v1.0 settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the Graph `API` base `URL`.
    #[must_use]
    pub fn with_graph_base_url(mut self, url: impl Into<String>) -> Self {
        self.graph_base_url = url.into();
        self
    }

    /// Overrides the default target configuration.
    #[must_use]
    pub fn with_default_target(mut self, target: OutlookTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds a per-tenant target configuration override.
    #[must_use]
    pub fn with_tenant_target(mut self, tenant: TenantKey, target: OutlookTargetConfig) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates connector-level and per-tenant configurations.
    ///
    /// # Errors
    ///
    /// Returns [`OutlookError::InvalidConfig`] on invalid settings.
    pub fn validate(&self) -> Result<(), OutlookError> {
        if self.graph_base_url.trim().is_empty() {
            return Err(OutlookError::InvalidConfig(
                "graph_base_url must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(OutlookError::InvalidConfig(
                "request_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| OutlookError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}
