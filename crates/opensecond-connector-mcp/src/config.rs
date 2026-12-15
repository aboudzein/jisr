//! Configuration and declarative manifest for `opensecond-connector-mcp`.

use std::collections::BTreeMap;

use opensecond_connector_core::{AuthFlow, Capabilities, ConnectorManifest, TenantKey};

use crate::error::McpError;

/// Canonical connector manifest identifier for `opensecond-connector-mcp`.
pub const MCP_SOURCE: &str = "mcp";

/// Default client name advertised in `MCP` `initialize`.
pub const DEFAULT_CLIENT_NAME: &str = "connectors";

/// Default client version advertised in `MCP` `initialize`.
pub const DEFAULT_CLIENT_VERSION: &str = "0.1.0";

/// Default timeout in seconds for `tools/call` executions.
pub const DEFAULT_TOOL_CALL_TIMEOUT_SECS: u64 = 120;

/// Default timeout in seconds for control calls (`initialize`, `tools/list`).
pub const DEFAULT_CONTROL_TIMEOUT_SECS: u64 = 10;

/// Default cached `tools/list` lifetime in seconds.
pub const DEFAULT_TOOL_LIST_TTL_SECS: u64 = 300;

/// Default maximum response size in bytes read from an `MCP` server (`1 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Default [`opensecond_connector_core::SecretStore`] key used when `require_auth` is `true`.
pub const DEFAULT_TOKEN_SECRET_KEY: &str = "oauth_access_token";

/// Returns the declarative onboarding manifest for remote `MCP` servers.
pub fn mcp_manifest() -> ConnectorManifest {
    ConnectorManifest::new(
        MCP_SOURCE,
        "Model Context Protocol (MCP)",
        "Streamable-HTTP remote MCP session proxy with OAuth authentication and tool-list caching",
        AuthFlow::McpOAuth,
    )
    .with_capabilities(Capabilities {
        read: false,
        watch: false,
        act: true,
    })
    .with_setup_steps([
        "Discover OAuth metadata or bearer credentials for the MCP endpoint",
        "Complete initialize handshake and cache discovered tool schemas",
    ])
}

/// Per-tenant remote `MCP` server endpoint and safety configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    /// Streamable-`HTTP` `JSON-RPC` endpoint `URL`.
    pub endpoint_url: String,
    /// Client application name sent in `initialize.params.clientInfo.name`.
    pub client_name: String,
    /// Client application version sent in `initialize.params.clientInfo.version`.
    pub client_version: String,
    /// Deadline in seconds for `tools/call` requests.
    pub request_timeout_secs: u64,
    /// Deadline in seconds for `initialize` and `tools/list` control calls.
    pub control_timeout_secs: u64,
    /// Cached `tools/list` `TTL` in seconds (`0` disables caching).
    pub tool_list_ttl_secs: u64,
    /// Maximum response payload bytes buffered per `MCP` `HTTP` response.
    pub max_response_bytes: usize,
    /// Logical key in [`opensecond_connector_core::SecretStore`] holding the bearer token when authenticated.
    pub token_secret_key: String,
    /// When `false`, requests proceed unauthenticated if `token_secret_key` is absent.
    pub require_auth: bool,
}

impl McpServerConfig {
    /// Creates an [`McpServerConfig`] pointing at `endpoint_url` with production limits.
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            client_name: DEFAULT_CLIENT_NAME.to_owned(),
            client_version: DEFAULT_CLIENT_VERSION.to_owned(),
            request_timeout_secs: DEFAULT_TOOL_CALL_TIMEOUT_SECS,
            control_timeout_secs: DEFAULT_CONTROL_TIMEOUT_SECS,
            tool_list_ttl_secs: DEFAULT_TOOL_LIST_TTL_SECS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            token_secret_key: DEFAULT_TOKEN_SECRET_KEY.to_owned(),
            require_auth: true,
        }
    }

    /// Sets the `clientInfo` advertised in `initialize`.
    #[must_use]
    pub fn with_client_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.client_name = name.into();
        self.client_version = version.into();
        self
    }

    /// Configures timeouts in seconds for tool calls and control messages.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        request_timeout_secs: u64,
        control_timeout_secs: u64,
    ) -> Self {
        self.request_timeout_secs = request_timeout_secs;
        self.control_timeout_secs = control_timeout_secs;
        self
    }

    /// Configures `tools/list` cache `TTL` in seconds.
    #[must_use]
    pub const fn with_tool_list_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.tool_list_ttl_secs = ttl_secs;
        self
    }

    /// Caps the maximum response body size buffered per call.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Overrides the [`opensecond_connector_core::SecretStore`] key used for bearer credentials.
    #[must_use]
    pub fn with_token_secret_key(mut self, key: impl Into<String>) -> Self {
        self.token_secret_key = key.into();
        self
    }

    /// Configures whether missing bearer secrets should fail with `AuthExpired` (`true`)
    /// or send unauthenticated `HTTP` requests (`false`).
    #[must_use]
    pub const fn with_require_auth(mut self, require_auth: bool) -> Self {
        self.require_auth = require_auth;
        self
    }

    /// Validates server configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::InvalidConfig`] if `endpoint_url`, timeouts, `max_response_bytes`,
    /// or `token_secret_key` are invalid.
    pub fn validate(&self) -> Result<(), McpError> {
        if self.endpoint_url.trim().is_empty() {
            return Err(McpError::InvalidConfig(
                "endpoint_url must not be empty".to_owned(),
            ));
        }
        if self.request_timeout_secs == 0 || self.control_timeout_secs == 0 {
            return Err(McpError::InvalidConfig(
                "timeouts must be greater than zero".to_owned(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(McpError::InvalidConfig(
                "max_response_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.require_auth && self.token_secret_key.trim().is_empty() {
            return Err(McpError::InvalidConfig(
                "token_secret_key must not be empty when require_auth is true".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Top-level configuration for [`crate::McpConnector`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpConnectorConfig {
    /// Optional fallback server configuration applied to unbound tenants.
    pub default_server: Option<McpServerConfig>,
    /// Per-tenant server configurations.
    pub servers: BTreeMap<TenantKey, McpServerConfig>,
}

impl McpConnectorConfig {
    /// Creates an empty [`McpConnectorConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the fallback server configuration.
    #[must_use]
    pub fn with_default_server(mut self, server: McpServerConfig) -> Self {
        self.default_server = Some(server);
        self
    }

    /// Binds an explicit server configuration for `tenant`.
    #[must_use]
    pub fn with_tenant_server(mut self, tenant: TenantKey, server: McpServerConfig) -> Self {
        self.servers.insert(tenant, server);
        self
    }

    /// Validates all configured server entries.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::InvalidConfig`] if any server or tenant key fails validation.
    pub fn validate(&self) -> Result<(), McpError> {
        if let Some(default) = &self.default_server {
            default.validate()?;
        }
        for (tenant, server) in &self.servers {
            tenant
                .validate()
                .map_err(|err| McpError::InvalidConfig(err.to_string()))?;
            server.validate()?;
        }
        Ok(())
    }
}
