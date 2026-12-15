# `opensecond-connector-mcp`

Streamable-`HTTP` Model Context Protocol (`MCP`) client & [`opensecond_connector_core::ActionConnector`] for `connectors`:

- **Session Handshake & Auto-Recovery:** performs `JSON-RPC 2.0` `initialize` + `notifications/initialized`, tracks `mcp-session-id` headers per tenant, and re-initializes transparently when a session returns `HTTP 404` or `410`.
- **Deterministic Tool List Version Cache:** `McpConnector::list_tools` caches discovered tools with a `TTL` and computes a 16-hex `SHA-256` canonical version digest over sorted tool schemas.
- **Streamable `SSE` + `JSON` & Byte Caps:** supports both `application/json` and `text/event-stream` (`data:` line extraction), bounds response buffering to `max_response_bytes`, and retries transient pre-response transport/`5xx` errors with short pauses (`200ms`, `600ms`).
- **`ActionConnector` Integration:** executes `tools/call` or direct tool names via `ActionDispatcher` / `ConnectorRuntime::execute_action`.
