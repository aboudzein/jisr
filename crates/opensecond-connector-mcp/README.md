# `opensecond-connector-mcp`

Model Context Protocol (`MCP`) client & [`opensecond_connector_core::ActionConnector`] for `connectors`:

- **Two transports:** remote Streamable-`HTTP` (`McpTransport::StreamableHttp`, the default) and local child
  processes (`McpTransport::Stdio { command, args, env, cwd }`) speaking newline-delimited `JSON-RPC`.
- **Local `stdio` safety:** each `stdout` message is capped at `max_response_bytes`, `stderr` is drained into a
  bounded tail (`max_stderr_bytes`) used only in error messages, every call has a deadline, and the process is
  spawned with `kill_on_drop(true)` and discarded after any timeout or protocol error. The host environment is
  cleared except for `STDIO_ENV_PASSTHROUGH` (`PATH`, `HOME`, locale, temp dirs); pass credentials explicitly via `env`.
  Server-initiated `ping` requests are answered; other server requests get `-32601`.
- **Server identity:** `initialize` results are parsed into `McpServerInfo` (`name`, `version`, `title`,
  `instructions`); `McpConnector::discover_server` powers "Found Linear"-style onboarding. `instructions` is
  server-authored text and must be treated as untrusted.
- **Tool groups:** `classify_tools` sorts tools into `read` (default `Allow`), `change` (`Ask`), and `delete`
  (`Ask`, destructive) using `annotations` hints plus name verbs, always keeping the more cautious signal. Tools
  with no signal land in `change`: anything mutating defaults to `Ask`, never `Allow`.
- **Session Handshake & Auto-Recovery:** performs `initialize` + `notifications/initialized`, tracks
  `mcp-session-id` headers per tenant, and re-initializes transparently when a session returns `HTTP 404` or `410`.
- **Deterministic Tool List Version Cache:** `McpConnector::list_tools` caches discovered tools with a `TTL` and
  computes a 16-hex `SHA-256` canonical version digest over sorted tool schemas.
- **Streamable `SSE` + `JSON` & Byte Caps:** supports both `application/json` and `text/event-stream`, bounds
  response buffering to `max_response_bytes`, and retries transient pre-response transport/`5xx` errors.
- **`ActionConnector` Integration:** executes `tools/call` or direct tool names via `ActionDispatcher` /
  `ConnectorRuntime::execute_action`.
