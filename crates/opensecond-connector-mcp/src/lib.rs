//! # `opensecond-connector-mcp`
//!
//! Model Context Protocol (`MCP`) client and [`opensecond_connector_core::ActionConnector`]:
//!
//! - Transports: remote Streamable-`HTTP` (`JSON` and `SSE`) and local `stdio`
//!   ([`McpTransport::Stdio`]) with newline-delimited framing, byte caps, per-call
//!   timeouts, and `kill_on_drop` process cleanup.
//! - Session handshake & auto-reinitialization, with [`McpServerInfo`] captured from
//!   `initialize` (name, version, title, instructions).
//! - Deterministic `SHA-256` tool-list version caching.
//! - [`classify_tools`]: deterministic `read` / `change` / `delete` permission groups in
//!   which anything mutating defaults to `Ask`.

pub mod classify;
pub mod config;
pub mod connector;
pub mod error;
pub mod protocol;
mod stdio;

pub use classify::{McpToolGroup, McpToolKind, classify_tool, classify_tools};
pub use config::{
    DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_CONTROL_TIMEOUT_SECS,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_STDERR_BYTES, DEFAULT_TOKEN_SECRET_KEY,
    DEFAULT_TOOL_CALL_TIMEOUT_SECS, DEFAULT_TOOL_LIST_TTL_SECS, MCP_SOURCE, McpConnectorConfig,
    McpServerConfig, McpTransport, STDIO_ENV_PASSTHROUGH, mcp_manifest,
};
pub use connector::{ManualMcpClock, McpClock, McpConnector, SystemMcpClock};
pub use error::McpError;
pub use protocol::{
    McpServerInfo, McpToolAnnotations, McpToolDefinition, McpToolList, compute_tool_list_version,
};
