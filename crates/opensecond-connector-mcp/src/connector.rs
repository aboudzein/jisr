//! Streamable-`HTTP` [`McpConnector`] implementing session lifecycle, tool-list caching, and [`ActionConnector`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectorError, ConnectorManifest,
    SecretError, SecretStore, TenantKey, Timestamp,
};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{McpConnectorConfig, McpServerConfig, mcp_manifest};
use crate::error::McpError;
use crate::protocol::{
    JsonRpcResponse, McpToolDefinition, McpToolList, compute_tool_list_version, parse_jsonrpc_body,
};

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const RETRY_PAUSES_MS: [u64; 2] = [200, 600];

/// Clock port for deterministic `tools/list` cache `TTL` testing in [`McpConnector`].
pub trait McpClock: Send + Sync + fmt::Debug {
    /// Returns the current `UTC` timestamp.
    fn now(&self) -> Timestamp;
}

/// Production wall-clock [`McpClock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMcpClock;

impl McpClock for SystemMcpClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic [`McpClock`] for tests and simulations.
#[derive(Debug)]
pub struct ManualMcpClock {
    unix_secs: AtomicI64,
}

impl ManualMcpClock {
    /// Initializes the clock at `initial`.
    pub const fn new(initial: Timestamp) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.unix_secs()),
        }
    }

    /// Advances the clock forward by `secs` seconds.
    pub fn advance_secs(&self, secs: i64) -> Timestamp {
        let prev = self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        Timestamp::from_unix_secs(prev.saturating_add(secs))
    }
}

impl McpClock for ManualMcpClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}

#[derive(Debug, Clone, Default)]
struct TenantMcpState {
    session_id: Option<String>,
    cached_tools: Option<McpToolList>,
}

/// Streamable-`HTTP` remote `MCP` proxy implementing [`ActionConnector`].
pub struct McpConnector {
    manifest: ConnectorManifest,
    client: Client,
    default_server: Option<McpServerConfig>,
    servers: RwLock<BTreeMap<TenantKey, McpServerConfig>>,
    sessions: Mutex<BTreeMap<TenantKey, TenantMcpState>>,
    next_id: AtomicU64,
    clock: Arc<dyn McpClock>,
}

impl fmt::Debug for McpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .servers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("McpConnector")
            .field("manifest_id", &self.manifest.id)
            .field("server_count", &count)
            .finish_non_exhaustive()
    }
}

impl McpConnector {
    /// Constructs an [`McpConnector`] from a validated [`McpConnectorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] if configuration validation or `HTTP` client setup fails.
    pub fn new(config: McpConnectorConfig) -> Result<Self, McpError> {
        config.validate()?;
        let client = Client::builder()
            .build()
            .map_err(|err| McpError::HttpClient(err.to_string()))?;

        Ok(Self {
            manifest: mcp_manifest(),
            client,
            default_server: config.default_server,
            servers: RwLock::new(config.servers),
            sessions: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            clock: Arc::new(SystemMcpClock),
        })
    }

    /// Overrides the clock used for `tools/list` `TTL` cache validation.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn McpClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Binds or replaces a per-tenant [`McpServerConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`McpError::InvalidConfig`] if validation fails.
    pub fn bind_tenant_server(
        &self,
        tenant: &TenantKey,
        server: McpServerConfig,
    ) -> Result<(), McpError> {
        tenant
            .validate()
            .map_err(|err| McpError::InvalidConfig(err.to_string()))?;
        server.validate()?;
        {
            let mut guard = self.servers.write().unwrap_or_else(PoisonError::into_inner);
            guard.insert(tenant.clone(), server);
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.remove(tenant);
        Ok(())
    }

    /// Performs an explicit `initialize` + `notifications/initialized` `MCP` handshake for `tenant`
    /// and caches any returned `mcp-session-id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] if server config/credentials are missing or initialization fails.
    pub async fn initialize_session(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<Option<String>, ConnectorError> {
        let server = self.resolve_server(tenant)?;
        let token = self.resolve_token(tenant, &server, secrets).await?;
        self.perform_initialize(tenant, &server, token.as_deref())
            .await
    }

    /// Discovers tools from the tenant's `MCP` server, returning a cached [`McpToolList`]
    /// with deterministic 16-char version hash when still inside `tool_list_ttl_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] on auth, transport, size cap, or `JSON-RPC` error.
    pub async fn list_tools(
        &self,
        tenant: &TenantKey,
        secrets: &dyn SecretStore,
    ) -> Result<McpToolList, ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        let server = self.resolve_server(tenant)?;
        let now = self.clock.now();

        if server.tool_list_ttl_secs > 0 {
            let guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(tenant).and_then(|s| s.cached_tools.as_ref()) {
                let ttl = i64::try_from(server.tool_list_ttl_secs).unwrap_or(i64::MAX);
                if !cached.cached_at_utc.plus_secs(ttl).is_expired_at(now) {
                    return Ok(cached.clone());
                }
            }
        }

        let token = self.resolve_token(tenant, &server, secrets).await?;
        let rpc_res = self
            .rpc_with_session(
                tenant,
                &server,
                token.as_deref(),
                "tools/list",
                json!({}),
                server.control_timeout_secs,
            )
            .await?;

        let result_val = unwrap_rpc_result(rpc_res, "tools/list")?;
        let parsed: ToolsListResult = serde_json::from_value(result_val).map_err(|err| {
            ConnectorError::fatal(format!("invalid MCP tools/list response: {err}"))
        })?;

        let mut tools = parsed.tools;
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        let version = compute_tool_list_version(&tools);
        let list = McpToolList {
            version,
            tools,
            cached_at_utc: self.clock.now(),
        };

        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entry(tenant.clone()).or_default().cached_tools = Some(list.clone());
        Ok(list)
    }

    /// Invokes a remote `MCP` tool via `tools/call` and returns the raw `JSON-RPC` `result` object.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] on auth, transport, response byte cap, or `MCP` tool errors.
    pub async fn call_tool(
        &self,
        tenant: &TenantKey,
        tool_name: &str,
        arguments: Value,
        secrets: &dyn SecretStore,
    ) -> Result<Value, ConnectorError> {
        tenant
            .validate()
            .map_err(|err| ConnectorError::fatal(err.to_string()))?;
        if tool_name.trim().is_empty() {
            return Err(ConnectorError::fatal("MCP tool name must not be empty"));
        }
        let server = self.resolve_server(tenant)?;
        let token = self.resolve_token(tenant, &server, secrets).await?;
        let params = json!({
            "name": tool_name,
            "arguments": arguments,
        });
        let rpc_res = self
            .rpc_with_session(
                tenant,
                &server,
                token.as_deref(),
                "tools/call",
                params,
                server.request_timeout_secs,
            )
            .await?;

        let result = unwrap_rpc_result(rpc_res, tool_name)?;
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(ConnectorError::fatal(format!(
                "MCP tool `{tool_name}` reported error: {result}"
            )));
        }
        Ok(result)
    }

    fn resolve_server(&self, tenant: &TenantKey) -> Result<McpServerConfig, ConnectorError> {
        let guard = self.servers.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(srv) = guard.get(tenant) {
            return Ok(srv.clone());
        }
        drop(guard);
        self.default_server.clone().ok_or_else(|| {
            ConnectorError::fatal(format!("no MCP server configured for tenant `{tenant}`"))
        })
    }

    async fn resolve_token(
        &self,
        tenant: &TenantKey,
        server: &McpServerConfig,
        secrets: &dyn SecretStore,
    ) -> Result<Option<String>, ConnectorError> {
        match secrets.get_secret(tenant, &server.token_secret_key).await {
            Ok(tok) if !tok.trim().is_empty() => Ok(Some(tok)),
            Ok(_) | Err(SecretError::NotFound { .. }) if !server.require_auth => Ok(None),
            Ok(_) => Err(ConnectorError::auth_expired(format!(
                "empty MCP access token for `{tenant}`"
            ))),
            Err(SecretError::NotFound { key, .. }) => Err(ConnectorError::auth_expired(format!(
                "missing MCP secret `{key}` for `{tenant}`"
            ))),
            Err(SecretError::Backend(msg)) => Err(ConnectorError::transient(format!(
                "secret store failure reading `{}`: {msg}",
                server.token_secret_key
            ))),
        }
    }

    async fn perform_initialize(
        &self,
        tenant: &TenantKey,
        server: &McpServerConfig,
        token: Option<&str>,
    ) -> Result<Option<String>, ConnectorError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": server.client_name,
                    "version": server.client_version,
                }
            }
        });

        let outcome = self
            .post_jsonrpc_with_retries(
                server,
                token,
                None,
                &init_payload,
                id,
                server.control_timeout_secs,
            )
            .await
            .map_err(RpcSendError::into_connector)?;
        let session_id = outcome.session_id;
        {
            let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .entry(tenant.clone())
                .or_default()
                .session_id
                .clone_from(&session_id);
        }

        // Best-effort notifications/initialized per MCP specification
        let notif_payload = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let mut req = self
            .client
            .post(&server.endpoint_url)
            .timeout(Duration::from_secs(server.control_timeout_secs))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .json(&notif_payload);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        if let Some(sid) = &session_id {
            req = req.header(MCP_SESSION_HEADER, sid);
        }
        let _ = req.send().await;

        Ok(session_id)
    }

    async fn rpc_with_session(
        &self,
        tenant: &TenantKey,
        server: &McpServerConfig,
        token: Option<&str>,
        method: &str,
        params: Value,
        timeout_secs: u64,
    ) -> Result<JsonRpcResponse, ConnectorError> {
        let existing_sid = {
            let guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(tenant).and_then(|s| s.session_id.clone())
        };
        let sid = match existing_sid {
            Some(s) => Some(s),
            None => self.perform_initialize(tenant, server, token).await?,
        };

        match self
            .send_rpc_once(server, token, sid.as_deref(), method, &params, timeout_secs)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(RpcSendError::SessionExpired) => {
                // Re-initialize cleanly once on HTTP 404/410 session expiration.
                let new_sid = self.perform_initialize(tenant, server, token).await?;
                self.send_rpc_once(
                    server,
                    token,
                    new_sid.as_deref(),
                    method,
                    &params,
                    timeout_secs,
                )
                .await
                .map_err(RpcSendError::into_connector)
            }
            Err(RpcSendError::Connector(err)) => Err(err),
        }
    }

    async fn send_rpc_once(
        &self,
        server: &McpServerConfig,
        token: Option<&str>,
        session_id: Option<&str>,
        method: &str,
        params: &Value,
        timeout_secs: u64,
    ) -> Result<JsonRpcResponse, RpcSendError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let outcome = self
            .post_jsonrpc_with_retries(server, token, session_id, &payload, id, timeout_secs)
            .await?;
        Ok(outcome.rpc)
    }

    async fn post_jsonrpc_with_retries(
        &self,
        server: &McpServerConfig,
        token: Option<&str>,
        session_id: Option<&str>,
        payload: &Value,
        expected_id: u64,
        timeout_secs: u64,
    ) -> Result<HttpRpcOutcome, RpcSendError> {
        let mut pauses = RETRY_PAUSES_MS.iter().copied();
        loop {
            let mut req = self
                .client
                .post(&server.endpoint_url)
                .timeout(Duration::from_secs(timeout_secs))
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json, text/event-stream")
                .json(payload);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            if let Some(sid) = session_id {
                req = req.header(MCP_SESSION_HEADER, sid);
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(err) => {
                    if let Some(pause_ms) = pauses.next() {
                        tokio::time::sleep(Duration::from_millis(pause_ms)).await;
                        continue;
                    }
                    return Err(RpcSendError::Connector(ConnectorError::transient(format!(
                        "MCP transport failure: {err}"
                    ))));
                }
            };

            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(RpcSendError::Connector(ConnectorError::auth_expired(
                    format!("MCP endpoint returned HTTP {status}"),
                )));
            }
            if (status == StatusCode::NOT_FOUND || status == StatusCode::GONE)
                && session_id.is_some()
            {
                return Err(RpcSendError::SessionExpired);
            }
            if matches!(
                status,
                StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            ) && let Some(pause_ms) = pauses.next()
            {
                tokio::time::sleep(Duration::from_millis(pause_ms)).await;
                continue;
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                return Err(RpcSendError::Connector(ConnectorError::rate_limited(
                    30,
                    "MCP endpoint rate limited",
                )));
            }

            let headers = resp.headers().clone();
            let sid = header_str(&headers, MCP_SESSION_HEADER);
            let content_type = header_str(&headers, CONTENT_TYPE.as_str());
            let bytes = read_bounded_body(resp, server.max_response_bytes)
                .await
                .map_err(RpcSendError::Connector)?;

            if !status.is_success() {
                let text = String::from_utf8_lossy(&bytes);
                let err = if status.is_server_error() {
                    ConnectorError::transient(format!("MCP server error {status}: {text}"))
                } else {
                    ConnectorError::fatal(format!("MCP HTTP {status}: {text}"))
                };
                return Err(RpcSendError::Connector(err));
            }

            let rpc = parse_jsonrpc_body(content_type.as_deref(), &bytes, expected_id)
                .map_err(RpcSendError::Connector)?;
            return Ok(HttpRpcOutcome {
                session_id: sid,
                rpc,
            });
        }
    }
}

impl ActionConnector for McpConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>> {
        Box::pin(async move {
            let (tool_name, arguments) = extract_action_tool_and_args(request)?;
            let result = self
                .call_tool(&request.tenant, &tool_name, arguments, secrets)
                .await?;
            let now = self.clock.now();
            let mut receipt = ActionReceipt::new(Some(tool_name), now);
            receipt.metadata.insert("result".to_owned(), result);
            Ok(receipt)
        })
    }
}

struct HttpRpcOutcome {
    session_id: Option<String>,
    rpc: JsonRpcResponse,
}

enum RpcSendError {
    SessionExpired,
    Connector(ConnectorError),
}

impl RpcSendError {
    fn into_connector(self) -> ConnectorError {
        match self {
            Self::SessionExpired => ConnectorError::fatal("MCP session expired after retry"),
            Self::Connector(err) => err,
        }
    }
}

#[derive(Deserialize)]
struct ToolsListResult {
    #[serde(default)]
    tools: Vec<McpToolDefinition>,
}

fn unwrap_rpc_result(resp: JsonRpcResponse, op: &str) -> Result<Value, ConnectorError> {
    if let Some(err) = resp.error {
        return Err(ConnectorError::fatal(format!(
            "MCP JSON-RPC error {} on `{op}`: {}",
            err.code, err.message
        )));
    }
    resp.result
        .ok_or_else(|| ConnectorError::fatal(format!("MCP `{op}` response missing `result`")))
}

fn extract_action_tool_and_args(
    request: &ActionRequest,
) -> Result<(String, Value), ConnectorError> {
    if matches!(request.action.as_str(), "tools/call" | "call_tool") {
        let name = request
            .payload
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::fatal("MCP `tools/call` action payload requires non-empty `name`")
            })?
            .to_owned();
        let args = request
            .payload
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        Ok((name, args))
    } else {
        Ok((request.action.clone(), request.payload.clone()))
    }
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ConnectorError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| ConnectorError::transient(format!("failed reading MCP stream: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ConnectorError::fatal(format!(
                "MCP response body exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
