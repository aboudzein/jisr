//! Typed error definitions for `opensecond-connector-mcp`.

use thiserror::Error;

/// Failure constructing or configuring [`crate::McpConnector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpError {
    /// Server or connector configuration failed validation.
    #[error("invalid MCP connector configuration: {0}")]
    InvalidConfig(String),
    /// Building the underlying `HTTP` client failed.
    #[error("failed to initialize MCP HTTP client: {0}")]
    HttpClient(String),
}
