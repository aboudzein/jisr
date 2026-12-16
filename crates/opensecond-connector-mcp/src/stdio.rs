//! Local `stdio` transport: newline-delimited `JSON-RPC 2.0` over a child process.
//!
//! - One `JSON` message per line on `stdin`/`stdout`; `stderr` is drained in the
//!   background into a bounded tail buffer used only for diagnostics.
//! - Every `stdout` line is capped at `max_response_bytes`; a longer line fails the
//!   call and the process is discarded.
//! - The child is spawned with `kill_on_drop(true)`, so dropping the session (after a
//!   timeout, protocol error, or explicit close) terminates the process.
//! - Server-initiated requests are answered (`ping` with an empty result, anything else
//!   with `-32601 Method not found`) so a server never blocks waiting on the client.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};

use opensecond_connector_core::ConnectorError;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::config::{McpServerConfig, McpTransport, STDIO_ENV_PASSTHROUGH};
use crate::protocol::JsonRpcResponse;

/// Bounded buffer keeping the most recent `cap` bytes written to it.
#[derive(Debug)]
struct TailBuffer {
    cap: usize,
    bytes: Vec<u8>,
}

impl TailBuffer {
    fn push(&mut self, chunk: &[u8]) {
        if chunk.len() >= self.cap {
            self.bytes.clear();
            self.bytes
                .extend_from_slice(&chunk[chunk.len() - self.cap..]);
            return;
        }
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() > self.cap {
            let excess = self.bytes.len() - self.cap;
            self.bytes.drain(..excess);
        }
    }
}

/// A running local `MCP` server process.
pub(crate) struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_tail: Arc<Mutex<TailBuffer>>,
    stderr_task: Option<JoinHandle<()>>,
    max_line_bytes: usize,
}

impl std::fmt::Debug for StdioProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioProcess")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl Drop for StdioProcess {
    fn drop(&mut self) {
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
        // `kill_on_drop(true)` also covers this; an explicit kill makes intent obvious.
        let _ = self.child.start_kill();
    }
}

impl StdioProcess {
    /// Spawns the configured command with a filtered environment.
    pub(crate) fn spawn(server: &McpServerConfig) -> Result<Self, ConnectorError> {
        let McpTransport::Stdio {
            command,
            args,
            env,
            cwd,
        } = &server.transport
        else {
            return Err(ConnectorError::fatal(
                "stdio transport requested for a non-stdio MCP server",
            ));
        };

        let mut cmd = Command::new(command);
        cmd.args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for key in STDIO_ENV_PASSTHROUGH {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd.envs(env);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        let mut child = cmd.spawn().map_err(|err| {
            ConnectorError::fatal(format!(
                "failed to spawn MCP stdio server `{command}`: {err}"
            ))
        })?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(ConnectorError::fatal(
                "MCP stdio server pipes were not captured",
            ));
        };

        let stderr_tail = Arc::new(Mutex::new(TailBuffer {
            cap: server.max_stderr_bytes.max(1),
            bytes: Vec::new(),
        }));
        let tail = stderr_tail.clone();
        let stderr_task = tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => tail
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(&buf[..n]),
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_tail,
            stderr_task: Some(stderr_task),
            max_line_bytes: server.max_response_bytes,
        })
    }

    /// Returns the operating-system process id, if the child is still running.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Returns the bounded tail of the server's `stderr` (lossy UTF-8).
    pub(crate) fn stderr_tail(&self) -> String {
        let guard = self
            .stderr_tail
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&guard.bytes).into_owned()
    }

    /// Sends a `JSON-RPC` notification (no response expected).
    pub(crate) async fn notify(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), ConnectorError> {
        let mut msg = json!({ "jsonrpc": "2.0", "method": method });
        if let Some(p) = params {
            msg["params"] = p;
        }
        self.write_message(&msg).await
    }

    /// Sends one request and reads lines until the response with `id` arrives.
    pub(crate) async fn request(
        &mut self,
        id: u64,
        method: &str,
        params: &Value,
    ) -> Result<JsonRpcResponse, ConnectorError> {
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.write_message(&msg).await?;

        loop {
            let Some(line) = self.read_line().await? else {
                return Err(self.exited_error());
            };
            let trimmed = line.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_slice::<Value>(trimmed) else {
                // Not a JSON-RPC message (for example a stray log line); skip it.
                continue;
            };
            if let Some(method) = value.get("method").and_then(Value::as_str) {
                if let Some(req_id) = value.get("id") {
                    self.answer_server_request(req_id.clone(), method).await?;
                }
                continue;
            }
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                return serde_json::from_value::<JsonRpcResponse>(value).map_err(|err| {
                    ConnectorError::fatal(format!("invalid MCP stdio JSON-RPC response: {err}"))
                });
            }
        }
    }

    async fn answer_server_request(
        &mut self,
        req_id: Value,
        method: &str,
    ) -> Result<(), ConnectorError> {
        let reply = if method == "ping" {
            json!({ "jsonrpc": "2.0", "id": req_id, "result": {} })
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": "Method not found" }
            })
        };
        self.write_message(&reply).await
    }

    async fn write_message(&mut self, msg: &Value) -> Result<(), ConnectorError> {
        let mut line = serde_json::to_vec(msg)
            .map_err(|err| ConnectorError::fatal(format!("failed to encode MCP message: {err}")))?;
        line.push(b'\n');
        let res = async {
            self.stdin.write_all(&line).await?;
            self.stdin.flush().await
        }
        .await;
        res.map_err(|err| {
            ConnectorError::transient(format!(
                "failed writing to MCP stdio server: {err}{}",
                self.stderr_suffix()
            ))
        })
    }

    /// Reads one `\n`-terminated line, failing once it exceeds `max_line_bytes`.
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, ConnectorError> {
        let mut line = Vec::new();
        loop {
            let available = self.stdout.fill_buf().await.map_err(|err| {
                ConnectorError::transient(format!("failed reading MCP stdio server: {err}"))
            })?;
            if available.is_empty() {
                return Ok(if line.is_empty() { None } else { Some(line) });
            }
            let (chunk, done) = match available.iter().position(|b| *b == b'\n') {
                Some(pos) => (&available[..pos], Some(pos + 1)),
                None => (available, None),
            };
            if line.len().saturating_add(chunk.len()) > self.max_line_bytes {
                return Err(ConnectorError::fatal(format!(
                    "MCP stdio message exceeded {} byte limit",
                    self.max_line_bytes
                )));
            }
            line.extend_from_slice(chunk);
            let consumed = done.unwrap_or(available.len());
            self.stdout.consume(consumed);
            if done.is_some() {
                return Ok(Some(line));
            }
        }
    }

    fn exited_error(&mut self) -> ConnectorError {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => format!(" ({status})"),
            _ => String::new(),
        };
        ConnectorError::transient(format!(
            "MCP stdio server closed stdout{status}{}",
            self.stderr_suffix()
        ))
    }

    fn stderr_suffix(&self) -> String {
        let tail = self.stderr_tail();
        let tail = tail.trim();
        if tail.is_empty() {
            String::new()
        } else {
            format!("; stderr: {tail}")
        }
    }
}

/// Per-tenant slots holding at most one live process each.
pub(crate) type StdioSlots = Mutex<
    BTreeMap<opensecond_connector_core::TenantKey, Arc<tokio::sync::Mutex<Option<StdioProcess>>>>,
>;

#[cfg(test)]
mod tests {
    use super::TailBuffer;

    #[test]
    fn tail_buffer_keeps_only_the_last_cap_bytes() {
        let mut tail = TailBuffer {
            cap: 4,
            bytes: Vec::new(),
        };
        tail.push(b"ab");
        tail.push(b"cdef");
        assert_eq!(tail.bytes, b"cdef");
        tail.push(b"0123456789");
        assert_eq!(tail.bytes, b"6789");
        tail.push(b"x");
        assert_eq!(tail.bytes, b"789x");
    }
}
