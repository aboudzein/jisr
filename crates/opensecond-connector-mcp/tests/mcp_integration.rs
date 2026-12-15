//! Integration tests for `opensecond-connector-mcp` covering session handshake, SSE responses, tool-list caching, byte caps, and `ActionDispatcher`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use opensecond_connector_core::{
    ActionRequest, ConnectorError, RetryDirective, SecretStore, TenantKey, Timestamp,
};
use opensecond_connector_mcp::{ManualMcpClock, McpConnector, McpConnectorConfig, McpServerConfig};
use opensecond_connector_runtime::{
    ActionDispatcher, ActionOutcome, InMemorySecretStore, InMemoryStateStore,
};
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount_init_mocks(server: &MockServer, session_id: &'static str) {
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"initialize""#))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", session_id)
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "protocolVersion": "2025-03-26" }
                })),
        )
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(body_string_contains(
            r#""method":"notifications/initialized""#,
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(server)
        .await;
}

async fn setup_mcp_fixture(
    server: &MockServer,
) -> (
    TenantKey,
    Arc<InMemorySecretStore>,
    Arc<ManualMcpClock>,
    Arc<McpConnector>,
) {
    let t0 = Timestamp::from_ymdhms(2026, 12, 12, 15, 0, 0);
    let tenant = TenantKey::new("org_northwind", "mcp-airtable");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "mcp.oauth.tok")
        .await
        .expect("secret");
    let clock = Arc::new(ManualMcpClock::new(t0));
    let connector = Arc::new(
        McpConnector::new(
            McpConnectorConfig::new().with_default_server(
                McpServerConfig::new(server.uri())
                    .with_tool_list_ttl_secs(60)
                    .with_max_response_bytes(4096),
            ),
        )
        .expect("connector")
        .with_clock(clock.clone()),
    );
    (tenant, secrets, clock, connector)
}

#[tokio::test]
async fn mcp_session_tool_cache_sse_and_action_dispatcher() {
    let server = MockServer::start().await;
    let (tenant, secrets, clock, connector) = setup_mcp_fixture(&server).await;
    mount_init_mocks(&server, "sess-1").await;

    let list_calls = Arc::new(AtomicUsize::new(0));
    let list_calls_clone = list_calls.clone();
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/list""#))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(move |_req: &wiremock::Request| {
            list_calls_clone.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "tools": [
                        { "name": "z_lookup", "description": "Second", "inputSchema": {} },
                        { "name": "a_query", "description": "First", "inputSchema": {} }
                    ]
                }
            }))
        })
        .mount(&server)
        .await;

    let list1 = connector
        .list_tools(&tenant, secrets.as_ref())
        .await
        .expect("list 1");
    assert_eq!(list1.version.len(), 16);
    assert_eq!(list1.tools[0].name, "a_query");
    assert_eq!(list_calls.load(Ordering::SeqCst), 1);

    clock.advance_secs(30);
    let list2 = connector
        .list_tools(&tenant, secrets.as_ref())
        .await
        .expect("list cached");
    assert_eq!(list2.version, list1.version);
    assert_eq!(list_calls.load(Ordering::SeqCst), 1);

    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/call""#))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(
                "data: {\"jsonrpc\":\"2.0\",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"row-42\"}]}}\n\n",
                "text/event-stream",
            ),
        )
        .mount(&server)
        .await;

    let mut dispatcher = ActionDispatcher::new(Arc::new(InMemoryStateStore::new()), secrets);
    dispatcher
        .register_connector(connector)
        .expect("reg action");

    let req = ActionRequest::new(
        tenant,
        "mcp-call-1",
        "tools/call",
        json!({ "name": "a_query", "arguments": { "limit": 10 } }),
    );
    let exec = dispatcher.execute("mcp", &req).await.expect("exec 1");
    assert!(matches!(exec, ActionOutcome::Executed { .. }));
    assert_eq!(exec.receipt().external_id.as_deref(), Some("a_query"));

    let dup = dispatcher.execute("mcp", &req).await.expect("exec dup");
    assert!(matches!(dup, ActionOutcome::Deduplicated { .. }));
}

#[tokio::test]
async fn mcp_reinit_on_404_byte_cap_and_401_auth_expired() {
    let server = MockServer::start().await;
    let (tenant, secrets, _, connector) = setup_mcp_fixture(&server).await;

    // Seed session sess-1 first, then expire it (404) so reinit yields sess-2
    mount_init_mocks(&server, "sess-1").await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/list""#))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 2, "result": { "tools": [] }
        })))
        .mount(&server)
        .await;
    connector
        .list_tools(&tenant, secrets.as_ref())
        .await
        .expect("seed sess-1");

    server.reset().await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/call""#))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(ResponseTemplate::new(404).set_body_string("session not found"))
        .mount(&server)
        .await;
    mount_init_mocks(&server, "sess-2").await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/call""#))
        .and(header("mcp-session-id", "sess-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 100,
            "result": { "content": [{ "type": "text", "text": "recovered" }] }
        })))
        .mount(&server)
        .await;

    let res_reinit = connector
        .call_tool(&tenant, "z_lookup", json!({}), secrets.as_ref())
        .await
        .expect("reinit ok");
    assert_eq!(res_reinit["content"][0]["text"], "recovered");

    // Oversized response rejected against 4096-byte cap & 401 maps to AuthExpired
    server.reset().await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/call""#))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(5000)))
        .mount(&server)
        .await;
    let too_big = connector
        .call_tool(&tenant, "z_lookup", json!({}), secrets.as_ref())
        .await
        .expect_err("must reject oversized payload");
    assert_eq!(too_big.directive, RetryDirective::Fatal);

    server.reset().await;
    Mock::given(method("POST"))
        .and(body_string_contains(r#""method":"tools/call""#))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let auth_err: ConnectorError = connector
        .call_tool(&tenant, "z_lookup", json!({}), secrets.as_ref())
        .await
        .expect_err("must classify 401");
    assert_eq!(auth_err.directive, RetryDirective::AuthExpired);
}
