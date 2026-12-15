//! Declarative 1-step connector onboarding manifests.
//!
//! Host applications (desktop apps, CLI wizards, or multi-tenant web consoles)
//! inspect a [`ConnectorManifest`] to render connection cards, start the right
//! authentication flow, and enforce read/watch/act permissions without
//! hardcoding per-provider setup UI logic.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Authentication / onboarding mechanism declared by a connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFlow {
    /// Browser OAuth 2.0 Authorization Code flow with PKCE.
    OAuth2Pkce,
    /// Model Context Protocol OAuth flow discovered from server metadata.
    McpOAuth,
    /// Ephemeral QR code pairing (for example, chat device linking).
    QrCode,
    /// User-supplied API key or personal access token.
    ApiKey,
    /// Operating-system privacy permission grant (for example, macOS TCC access).
    LocalPermission,
}

/// Capabilities supported by a connector implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    /// Connector supports pulling historical or incremental inbound events.
    pub read: bool,
    /// Connector can emit or react to near-real-time push hints/webhooks.
    pub watch: bool,
    /// Connector implements outbound [`ActionConnector`](crate::ActionConnector) writes.
    pub act: bool,
}

impl Capabilities {
    /// Read-only pull connector (`read = true`).
    pub const fn read_only() -> Self {
        Self {
            read: true,
            watch: false,
            act: false,
        }
    }

    /// Hybrid ingestion connector supporting both pull and push watch (`read = true, watch = true`).
    pub const fn read_watch() -> Self {
        Self {
            read: true,
            watch: true,
            act: false,
        }
    }

    /// Full bidirectional connector (`read = true, watch = true, act = true`).
    pub const fn full() -> Self {
        Self {
            read: true,
            watch: true,
            act: true,
        }
    }
}

/// Declarative metadata describing how to onboard and describe a connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorManifest {
    /// Stable machine identifier (for example `"gmail"`, `"slack"`, `"macos-mail"`).
    pub id: String,
    /// Human-friendly title shown in onboarding UIs.
    pub display_name: String,
    /// Concise summary of what the connector bridges.
    pub description: String,
    /// Primary onboarding flow required to authorize a tenant connection.
    pub auth_flow: AuthFlow,
    /// Ordered 1-step or short guided setup instructions presented to the user.
    pub setup_steps: Vec<String>,
    /// Declared read / watch / act capability flags.
    pub capabilities: Capabilities,
}

impl ConnectorManifest {
    /// Creates a connector manifest with `Capabilities::read_only()` by default.
    pub fn new(
        id: impl Into<String>,
        display_name: impl Into<String>,
        description: impl Into<String>,
        auth_flow: AuthFlow,
    ) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            description: description.into(),
            auth_flow,
            setup_steps: Vec::new(),
            capabilities: Capabilities::read_only(),
        }
    }

    /// Appends one ordered onboarding instruction step.
    #[must_use]
    pub fn with_setup_step(mut self, step: impl Into<String>) -> Self {
        self.setup_steps.push(step.into());
        self
    }

    /// Replaces the setup instructions with the provided sequence.
    #[must_use]
    pub fn with_setup_steps<I, S>(mut self, steps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.setup_steps = steps.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the connector's declared [`Capabilities`].
    #[must_use]
    pub const fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Validates that required manifest metadata fields are non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if `id`, `display_name`, or `description` is blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.id.trim().is_empty() {
            return Err(CoreError::EmptyField("manifest.id"));
        }
        if self.display_name.trim().is_empty() {
            return Err(CoreError::EmptyField("manifest.display_name"));
        }
        if self.description.trim().is_empty() {
            return Err(CoreError::EmptyField("manifest.description"));
        }
        Ok(())
    }
}
