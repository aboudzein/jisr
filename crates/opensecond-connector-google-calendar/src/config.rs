//! Configuration and manifest metadata for `opensecond-connector-google-calendar`.

use std::collections::BTreeMap;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey};

use crate::error::GoogleCalendarError;

/// Canonical source identifier stamped onto Google Calendar [`opensecond_connector_core::SignalEvent`] items.
pub const GOOGLE_CALENDAR_SOURCE: &str = "google-calendar";

/// Default Google Calendar `REST` v3 base `URL`.
pub const DEFAULT_API_BASE_URL: &str = "https://www.googleapis.com/calendar/v3";

/// Default [`opensecond_connector_core::SecretStore`] key used to read the `OAuth` bearer token.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "oauth_access_token";

/// Default `HTTP` timeout per request in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default `maxResults` page size passed to `events.list`.
pub const DEFAULT_MAX_RESULTS: u32 = 100;

/// Default `User-Agent` header.
pub const DEFAULT_USER_AGENT: &str = "opensecond-connector-google-calendar/0.1";

/// Returns the declarative onboarding manifest for Google Calendar.
pub fn google_calendar_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        GOOGLE_CALENDAR_SOURCE,
        "Google Calendar",
        "Incremental Google Calendar syncToken bridge and meeting lifecycle actions",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities {
        read: true,
        watch: false,
        act: true,
    })
    .with_setup_steps([
        "Connect Google Calendar via OAuth2 authorization",
        "Grant calendar.events scope",
    ])
}

/// Per-tenant target settings for Google Calendar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleCalendarTargetConfig {
    /// Google Calendar `ID` (typically `"primary"`).
    pub calendar_id: String,
    /// Optional `RFC 3339` `timeMin` applied only during initial full sync.
    pub initial_time_min_rfc3339: Option<String>,
    /// Maximum events per page (`1..=2500`).
    pub max_results: u32,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the `OAuth` access token.
    pub token_secret_key: String,
}

impl Default for GoogleCalendarTargetConfig {
    fn default() -> Self {
        Self {
            calendar_id: "primary".to_owned(),
            initial_time_min_rfc3339: None,
            max_results: DEFAULT_MAX_RESULTS,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
        }
    }
}

impl GoogleCalendarTargetConfig {
    /// Creates a target configuration pointing at the user's `"primary"` calendar.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the target Google Calendar `ID`.
    #[must_use]
    pub fn with_calendar_id(mut self, calendar_id: impl Into<String>) -> Self {
        self.calendar_id = calendar_id.into();
        self
    }

    /// Sets an initial `RFC 3339` lower bound for initial backfill without `syncToken`.
    #[must_use]
    pub fn with_initial_time_min(mut self, rfc3339: impl Into<String>) -> Self {
        self.initial_time_min_rfc3339 = Some(rfc3339.into());
        self
    }

    /// Overrides the per-page result limit.
    #[must_use]
    pub const fn with_max_results(mut self, max_results: u32) -> Self {
        self.max_results = max_results;
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for `OAuth` bearer tokens.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Validates target settings.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleCalendarError::InvalidConfig`] if `calendar_id`, `token_secret_key`,
    /// or `max_results` is invalid.
    pub fn validate(&self) -> Result<(), GoogleCalendarError> {
        if self.calendar_id.trim().is_empty() {
            return Err(GoogleCalendarError::InvalidConfig(
                "calendar_id must not be empty".to_owned(),
            ));
        }
        if self.token_secret_key.trim().is_empty() {
            return Err(GoogleCalendarError::InvalidConfig(
                "token_secret_key must not be empty".to_owned(),
            ));
        }
        if self.max_results == 0 || self.max_results > 2500 {
            return Err(GoogleCalendarError::InvalidConfig(
                "max_results must be within 1..=2500".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::GoogleCalendarConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleCalendarConnectorConfig {
    /// Base `API` `URL`.
    pub api_base_url: String,
    /// `HTTP` timeout per request in seconds.
    pub request_timeout_secs: u64,
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Optional fallback target configuration.
    pub default_target: Option<GoogleCalendarTargetConfig>,
    /// Per-tenant target overrides.
    pub targets: BTreeMap<TenantKey, GoogleCalendarTargetConfig>,
}

impl Default for GoogleCalendarConnectorConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_target: Some(GoogleCalendarTargetConfig::default()),
            targets: BTreeMap::new(),
        }
    }
}

impl GoogleCalendarConnectorConfig {
    /// Creates a [`GoogleCalendarConnectorConfig`] with default Google Calendar v3 endpoints.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the `API` base `URL`.
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    /// Overrides the default target configuration.
    #[must_use]
    pub fn with_default_target(mut self, target: GoogleCalendarTargetConfig) -> Self {
        self.default_target = Some(target);
        self
    }

    /// Binds a per-tenant target override.
    #[must_use]
    pub fn with_tenant_target(
        mut self,
        tenant: TenantKey,
        target: GoogleCalendarTargetConfig,
    ) -> Self {
        self.targets.insert(tenant, target);
        self
    }

    /// Validates connector and tenant target settings.
    ///
    /// # Errors
    ///
    /// Returns [`GoogleCalendarError::InvalidConfig`] on invalid settings.
    pub fn validate(&self) -> Result<(), GoogleCalendarError> {
        if self.api_base_url.trim().is_empty() {
            return Err(GoogleCalendarError::InvalidConfig(
                "api_base_url must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(GoogleCalendarError::InvalidConfig(
                "request_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if let Some(default) = &self.default_target {
            default.validate()?;
        }
        for (tenant, target) in &self.targets {
            tenant
                .validate()
                .map_err(|err| GoogleCalendarError::InvalidConfig(err.to_string()))?;
            target.validate()?;
        }
        Ok(())
    }
}
