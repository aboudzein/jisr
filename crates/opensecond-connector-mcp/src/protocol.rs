//! `MCP` `JSON-RPC 2.0`, `SSE` payload extraction, and canonical tool-list version hashing.

use opensecond_connector_core::{ConnectorError, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Single `MCP` tool definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    /// Unique tool name advertised by the `MCP` server.
    pub name: String,
    /// Optional human/model description of the tool.
    #[serde(default)]
    pub description: Option<String>,
    /// `JSON Schema` describing expected tool arguments.
    #[serde(default = "default_empty_schema")]
    pub input_schema: Value,
}

fn default_empty_schema() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Cached `MCP` tool list paired with a deterministic 16-hex schema version hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolList {
    /// First 16 lowercase hex characters of `SHA-256` over sorted canonical tool definitions.
    pub version: String,
    /// Discovered tool definitions sorted deterministically by `name`.
    pub tools: Vec<McpToolDefinition>,
    /// `UTC` timestamp when this tool list was fetched.
    pub cached_at_utc: Timestamp,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct JsonRpcResponse {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<JsonRpcErrorObject>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
}

/// Computes a deterministic 16-char lowercase hex hash over canonically sorted tool schemas.
pub fn compute_tool_list_version(tools: &[McpToolDefinition]) -> String {
    let mut sorted = tools.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let canonical = serde_json::to_vec(&sorted).unwrap_or_default();
    let digest = Sha256::digest(&canonical);
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses either a direct `JSON` `JSON-RPC 2.0` payload or `text/event-stream` (`SSE`) `data:` frames.
///
/// # Errors
///
/// Returns [`ConnectorError::fatal`] if no valid `JSON-RPC` response matches `expected_id`.
pub(crate) fn parse_jsonrpc_body(
    content_type: Option<&str>,
    body: &[u8],
    expected_id: u64,
) -> Result<JsonRpcResponse, ConnectorError> {
    let text = std::str::from_utf8(body)
        .map_err(|err| ConnectorError::fatal(format!("MCP response is not valid UTF-8: {err}")))?;
    let is_sse = content_type
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        || text.trim_start().starts_with("data:")
        || text.trim_start().starts_with("event:");

    if is_sse {
        parse_sse_frames(text, expected_id)
    } else {
        serde_json::from_str::<JsonRpcResponse>(text.trim())
            .map_err(|err| ConnectorError::fatal(format!("invalid MCP JSON-RPC response: {err}")))
    }
}

fn parse_sse_frames(text: &str, expected_id: u64) -> Result<JsonRpcResponse, ConnectorError> {
    let mut fallback: Option<JsonRpcResponse> = None;
    let mut event_buf = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            if !event_buf.is_empty() {
                event_buf.push('\n');
            }
            event_buf.push_str(rest.trim_start());
        } else if line.is_empty() && !event_buf.is_empty() {
            if let Some(matched) = process_sse_data(&event_buf, expected_id, &mut fallback) {
                return Ok(matched);
            }
            event_buf.clear();
        }
    }

    if !event_buf.is_empty()
        && let Some(matched) = process_sse_data(&event_buf, expected_id, &mut fallback)
    {
        return Ok(matched);
    }

    fallback.ok_or_else(|| {
        ConnectorError::fatal("MCP SSE stream ended without a valid JSON-RPC response frame")
    })
}

fn process_sse_data(
    data: &str,
    expected_id: u64,
    fallback: &mut Option<JsonRpcResponse>,
) -> Option<JsonRpcResponse> {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return None;
    }
    let parsed: JsonRpcResponse = serde_json::from_str(trimmed).ok()?;
    let id_matches = parsed
        .id
        .as_ref()
        .and_then(Value::as_u64)
        .is_some_and(|id| id == expected_id);
    if id_matches {
        return Some(parsed);
    }
    if parsed.result.is_some() || parsed.error.is_some() {
        *fallback = Some(parsed);
    }
    None
}
