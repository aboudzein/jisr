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

/// Default permission policy a host applies to an action group before the user customizes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionPolicyDefault {
    /// Run without asking (only valid for non-mutating groups).
    Allow,
    /// Ask the user before every call (the safe default).
    #[default]
    Ask,
    /// Never run.
    Never,
}

/// A named group of related actions sharing one default permission policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGroupSpec {
    /// Stable machine identifier unique within the manifest (for example `"read"`, `"send"`).
    pub id: String,
    /// Short human title (for example `"Send email"`).
    pub title: String,
    /// One-sentence explanation shown next to the policy toggle.
    #[serde(default)]
    pub description: String,
    /// Policy applied until the user picks another one.
    #[serde(default)]
    pub default_policy: ActionPolicyDefault,
    /// Whether actions in this group change upstream state.
    #[serde(default)]
    pub mutating: bool,
}

impl ActionGroupSpec {
    /// Creates a non-mutating group defaulting to [`ActionPolicyDefault::Allow`].
    pub fn read(
        id: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            description: description.into(),
            default_policy: ActionPolicyDefault::Allow,
            mutating: false,
        }
    }

    /// Creates a mutating group defaulting to [`ActionPolicyDefault::Ask`].
    pub fn mutating(
        id: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            description: description.into(),
            default_policy: ActionPolicyDefault::Ask,
            mutating: true,
        }
    }

    /// Overrides the default policy.
    #[must_use]
    pub const fn with_default_policy(mut self, policy: ActionPolicyDefault) -> Self {
        self.default_policy = policy;
        self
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
    /// Optional catalog category (for example `"email"`, `"calendar"`, `"developer"`).
    #[serde(default)]
    pub category: Option<String>,
    /// Action groups with default permission policies, for permission onboarding.
    #[serde(default)]
    pub action_groups: Vec<ActionGroupSpec>,
    /// Example prompts a host may suggest once the connection is live.
    #[serde(default)]
    pub starter_prompts: Vec<String>,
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
            category: None,
            action_groups: Vec::new(),
            starter_prompts: Vec::new(),
        }
    }

    /// Sets the catalog category.
    #[must_use]
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Appends one action group.
    #[must_use]
    pub fn with_action_group(mut self, group: ActionGroupSpec) -> Self {
        self.action_groups.push(group);
        self
    }

    /// Appends one starter prompt.
    #[must_use]
    pub fn with_starter_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.starter_prompts.push(prompt.into());
        self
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
    /// Returns [`CoreError::EmptyField`] if `id`, `display_name`, `description`, an action
    /// group `id`/`title`, or a starter prompt is blank, and [`CoreError::InvalidField`] if
    /// two action groups share an `id` or a mutating group defaults to
    /// [`ActionPolicyDefault::Allow`].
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
        let mut seen = std::collections::BTreeSet::new();
        for group in &self.action_groups {
            if group.id.trim().is_empty() {
                return Err(CoreError::EmptyField("manifest.action_groups.id"));
            }
            if group.title.trim().is_empty() {
                return Err(CoreError::EmptyField("manifest.action_groups.title"));
            }
            if !seen.insert(group.id.as_str()) {
                return Err(CoreError::InvalidField {
                    field: "manifest.action_groups.id",
                    reason: "action group ids must be unique",
                });
            }
            if group.mutating && group.default_policy == ActionPolicyDefault::Allow {
                return Err(CoreError::InvalidField {
                    field: "manifest.action_groups.default_policy",
                    reason: "mutating action groups must not default to allow",
                });
            }
        }
        if self.starter_prompts.iter().any(|p| p.trim().is_empty()) {
            return Err(CoreError::EmptyField("manifest.starter_prompts"));
        }
        Ok(())
    }
}
