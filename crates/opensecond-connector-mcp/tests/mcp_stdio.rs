//! Local `stdio` transport tests against a tiny POSIX shell `MCP` server.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use opensecond_connector_core::{RetryDirective, TenantKey};
use opensecond_connector_mcp::{
    McpConnector, McpConnectorConfig, McpServerConfig, McpToolKind, McpTransport,
};
use opensecond_connector_runtime::InMemorySecretStore;

/// Mock server: answers `initialize`, `tools/list`, and a few `tools/call` behaviors.
const MOCK_SERVER: &str = r#"
echo "mock server booting" >&2
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hi"}}'
      printf 'not json, just a stray log line\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"linear","title":"Linear","version":"1.4.0"},"instructions":"Call list_issues before create_issue."}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"list_issues","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"create_issue","inputSchema":{"type":"object"}},{"name":"delete_project","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"archive","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"destructiveHint":false}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      case "$line" in
        *'"name":"slow"'*)
          sleep 5
          ;;
        *'"name":"flood"'*)
          i=0
          while [ $i -lt 200 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; i=$((i+1)); done
          printf '\n'
          ;;
        *'"name":"crash"'*)
          i=0
          while [ $i -lt 400 ]; do echo "stderr noise line $i" >&2; i=$((i+1)); done
          echo "fatal: boom" >&2
          exit 3
          ;;
        *'"name":"echo_env"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"token=%s pid=%s"}]}}\n' "$id" "$MOCK_TOKEN" "$$"
          ;;
        *'"name":"ping_me"'*)
          printf '%s\n' '{"jsonrpc":"2.0","id":"srv-1","method":"ping"}'
          printf '%s\n' '{"jsonrpc":"2.0","id":"srv-2","method":"roots/list"}'
          IFS= read -r pong
          IFS= read -r roots
          case "$pong" in *'"id":"srv-1"'*'"result":{}'*|*'"result":{}'*'"id":"srv-1"'*) p=ok ;; *) p=bad ;; esac
          case "$roots" in *'-32601'*) r=ok ;; *) r=bad ;; esac
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ping=%s roots=%s"}]}}\n' "$id" "$p" "$r"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}],"isError":false}}\n' "$id"
          ;;
      esac
      ;;
  esac
done
"#;

fn write_script(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mcp-stdio-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("server.sh");
    std::fs::write(&path, MOCK_SERVER).expect("write script");
    path
}

fn stdio_connector(tag: &str, timeout_secs: u64, max_bytes: usize) -> (TenantKey, McpConnector) {
    let script = write_script(tag);
    let mut env = BTreeMap::new();
    env.insert("MOCK_TOKEN".to_owned(), "tok-123".to_owned());
    let transport = McpTransport::Stdio {
        command: "sh".to_owned(),
        args: vec![script.display().to_string()],
        env,
        cwd: script.parent().map(PathBuf::from),
    };
    let server = McpServerConfig::stdio(transport)
        .with_timeouts(timeout_secs, 5)
        .with_max_response_bytes(max_bytes)
        .with_max_stderr_bytes(512)
        .with_tool_list_ttl_secs(0);
    let tenant = TenantKey::new("org_acme", "mcp-local");
    let connector =
        McpConnector::new(McpConnectorConfig::new().with_tenant_server(tenant.clone(), server))
            .expect("connector");
    (tenant, connector)
}

#[tokio::test]
async fn stdio_initialize_captures_server_info_and_groups_tools() {
    let (tenant, connector) = stdio_connector("info", 5, 64 * 1024);
    let secrets = Arc::new(InMemorySecretStore::new());

    let info = connector
        .discover_server(&tenant, secrets.as_ref())
        .await
        .expect("discover");
    assert_eq!(info.name, "linear");
    assert_eq!(info.version, "1.4.0");
    assert_eq!(info.display_name(), "Linear");
    assert_eq!(
        info.instructions.as_deref(),
        Some("Call list_issues before create_issue.")
    );
    assert_eq!(connector.server_info(&tenant), Some(info));

    let groups = connector
        .tool_groups(&tenant, secrets.as_ref())
        .await
        .expect("groups");
    let by_kind: BTreeMap<McpToolKind, Vec<String>> =
        groups.iter().map(|g| (g.kind, g.tools.clone())).collect();
    assert_eq!(by_kind[&McpToolKind::Read], vec!["list_issues"]);
    assert_eq!(
        by_kind[&McpToolKind::Change],
        vec!["archive", "create_issue"]
    );
    // A server claiming readOnlyHint on a delete-named tool does not get auto-allowed.
    assert_eq!(by_kind[&McpToolKind::Delete], vec!["delete_project"]);

    let result = connector
        .call_tool(&tenant, "anything", serde_json::json!({}), secrets.as_ref())
        .await
        .expect("call");
    assert_eq!(result["content"][0]["text"], "ok");

    connector.close_session(&tenant).await;
    assert_eq!(connector.stdio_process_id(&tenant).await, None);
}

#[tokio::test]
async fn stdio_passes_explicit_env_and_answers_server_requests() {
    let (tenant, connector) = stdio_connector("env", 5, 64 * 1024);
    let secrets = InMemorySecretStore::new();

    let env_result = connector
        .call_tool(&tenant, "echo_env", serde_json::json!({}), &secrets)
        .await
        .expect("echo env");
    let text = env_result["content"][0]["text"].as_str().expect("text");
    assert!(text.starts_with("token=tok-123 pid="), "{text}");

    let ping = connector
        .call_tool(&tenant, "ping_me", serde_json::json!({}), &secrets)
        .await
        .expect("ping");
    assert_eq!(ping["content"][0]["text"], "ping=ok roots=ok");
}

#[tokio::test]
async fn stdio_timeout_kills_process_and_next_call_restarts() {
    let (tenant, connector) = stdio_connector("timeout", 1, 64 * 1024);
    let secrets = InMemorySecretStore::new();

    connector
        .call_tool(&tenant, "warmup", serde_json::json!({}), &secrets)
        .await
        .expect("warmup");
    let first_pid = connector.stdio_process_id(&tenant).await.expect("running");

    let err = connector
        .call_tool(&tenant, "slow", serde_json::json!({}), &secrets)
        .await
        .expect_err("times out");
    assert_eq!(err.directive, RetryDirective::Transient);
    assert!(err.message.contains("timed out"), "{}", err.message);
    assert_eq!(connector.stdio_process_id(&tenant).await, None);

    connector
        .call_tool(&tenant, "again", serde_json::json!({}), &secrets)
        .await
        .expect("restarted");
    let second_pid = connector
        .stdio_process_id(&tenant)
        .await
        .expect("running again");
    assert_ne!(first_pid, second_pid);

    #[cfg(target_os = "linux")]
    {
        // The timed-out process was killed: gone, or at most a zombie awaiting reaping.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let status = std::fs::read_to_string(format!("/proc/{first_pid}/status"));
        if let Ok(status) = status {
            assert!(
                status
                    .lines()
                    .any(|l| l.starts_with("State:") && l.contains('Z')),
                "{status}"
            );
        }
    }
}

#[tokio::test]
async fn stdio_enforces_line_cap_and_reports_bounded_stderr_on_exit() {
    let (tenant, connector) = stdio_connector("caps", 5, 2_048);
    let secrets = InMemorySecretStore::new();

    let err = connector
        .call_tool(&tenant, "flood", serde_json::json!({}), &secrets)
        .await
        .expect_err("line too long");
    assert!(err.message.contains("2048 byte limit"), "{}", err.message);

    let err = connector
        .call_tool(&tenant, "crash", serde_json::json!({}), &secrets)
        .await
        .expect_err("server exits");
    assert_eq!(err.directive, RetryDirective::Transient);
    assert!(err.message.contains("closed stdout"), "{}", err.message);
    // stderr is drained concurrently; when captured, only the bounded tail is kept.
    assert!(err.message.len() < 512 + 200, "{}", err.message.len());
    assert!(!err.message.contains("stderr noise line 0\n"));
}

#[test]
fn stdio_config_validation() {
    let empty = McpServerConfig::stdio(McpTransport::stdio("  ", Vec::<String>::new()));
    assert!(empty.validate().is_err());

    let mut env = BTreeMap::new();
    env.insert("BAD=KEY".to_owned(), "v".to_owned());
    let bad_env = McpServerConfig::stdio(McpTransport::Stdio {
        command: "server".to_owned(),
        args: Vec::new(),
        env,
        cwd: None,
    });
    assert!(bad_env.validate().is_err());

    let ok = McpServerConfig::stdio(McpTransport::stdio("npx", ["-y", "example-mcp"]));
    ok.validate().expect("valid");
    assert!(!ok.require_auth);
}
