//! # `opensecond-connector-mcp`
//!
//! Streamable-`HTTP` Model Context Protocol (`MCP`) client and [`opensecond_connector_core::ActionConnector`]
//! supporting session handshake & auto-reinitialization, deterministic `SHA-256`
//! tool-list version caching, `SSE` and `JSON` responses, and byte-cap streaming protection.

pub mod config;
pub mod connector;
pub mod error;
pub mod protocol;

pub use config::{
    DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_CONTROL_TIMEOUT_SECS,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TOKEN_SECRET_KEY, DEFAULT_TOOL_CALL_TIMEOUT_SECS,
    DEFAULT_TOOL_LIST_TTL_SECS, MCP_SOURCE, McpConnectorConfig, McpServerConfig, mcp_manifest,
};
pub use connector::{ManualMcpClock, McpClock, McpConnector, SystemMcpClock};
pub use error::McpError;
pub use protocol::{McpToolDefinition, McpToolList, compute_tool_list_version};
