//! Integration tests for `opensecond-connector-gmail` using `wiremock` and `ConnectorRuntime`.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use opensecond_connector_core::{
    ActionAttachment, ActionConnector, ActionRequest, HealthStatus, SecretStore, SignalKind,
    StateStore, TenantKey, Timestamp, WatchConnector,
};
use opensecond_connector_gmail::{
    GmailConnector, GmailConnectorConfig, GmailTargetConfig, ManualGmailClock, parse_pubsub_push,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, RuntimeConfig, SyncOutcome, WatchOutcome,
};
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount_gmail_initial_sync_mocks(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/users/me/profile"))
        .and(header("authorization", "Bearer ya29.test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "emailAddress": "buyer@northwind.example",
            "historyId": "1000"
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/me/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "messages": [{"id": "m-1"}]
        })))
        .mount(server)
        .await;

    let body_b64 = URL_SAFE_NO_PAD.encode("Supplier confirmed ship date Friday.");
    Mock::given(method("GET"))
        .and(path("/users/me/messages/m-1"))
        .and(query_param("format", "full"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "m-1",
            "threadId": "thr-1",
            "labelIds": ["INBOX"],
            "internalDate": "1796979600000",
            "payload": {
                "mimeType": "multipart/mixed",
                "headers": [
                    {"name": "Subject", "value": "PO-104 Update"},
                    {"name": "From", "value": "Li Wei <li@factory.example>"},
                    {"name": "To", "value": "buyer@northwind.example"},
                    {"name": "Message-ID", "value": "<msg1@factory.example>"}
                ],
                "parts": [
                    {
                        "mimeType": "text/plain",
                        "body": { "data": body_b64 }
                    },
                    {
                        "mimeType": "application/pdf",
                        "filename": "packing.pdf",
                        "body": { "attachmentId": "att-1", "size": 12 }
                    }
                ]
            }
        })))
        .mount(server)
        .await;

    let att_data = URL_SAFE_NO_PAD.encode(b"PDF-CONTENT!");
    Mock::given(method("GET"))
        .and(path("/users/me/messages/m-1/attachments/att-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "size": 12,
            "data": att_data
        })))
        .mount(server)
        .await;
}

async fn mount_gmail_history_delta_mocks(server: &MockServer) {
    let m2_b64 = URL_SAFE_NO_PAD.encode("Follow-up message");
    Mock::given(method("GET"))
        .and(path("/users/me/history"))
        .and(query_param("startHistoryId", "1000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "history": [{
                "messagesAdded": [{"message": {"id": "m-2"}}]
            }],
            "historyId": "1055"
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/me/messages/m-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "m-2",
            "threadId": "thr-1",
            "payload": {
                "mimeType": "text/plain",
                "body": { "data": m2_b64 }
            }
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn gmail_initial_backfill_pubsub_history_pull_404_recovery_and_attachments() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 11, 9, 0, 0);
    let tenant = TenantKey::new("org_northwind", "gmail-buyer");

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "ya29.test-token")
        .await
        .expect("secret");
    mount_gmail_initial_sync_mocks(&server).await;

    let connector = Arc::new(
        GmailConnector::new(
            GmailConnectorConfig::new()
                .with_api_base_url(server.uri())
                .with_default_target(
                    GmailTargetConfig::new().with_pubsub_topic("projects/p/topics/gmail"),
                ),
        )
        .expect("connector")
        .with_clock(Arc::new(ManualGmailClock::new(t0))),
    );

    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state,
        secrets.clone(),
        sink.clone(),
    )
    .with_clock(Arc::new(ManualClock::new(t0)));
    rt.register_connector(connector.clone()).expect("register");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let initial = rt.sync_once(&tenant).await.expect("initial pull");
    assert!(matches!(initial, SyncOutcome::Synced { emitted: 1, .. }));
    let events = sink.events_for_tenant(&tenant);
    assert_eq!(events[0].kind, SignalKind::Message);
    assert_eq!(events[0].thread_key.as_deref(), Some("thr-1"));
    assert_eq!(events[0].sender_key.as_deref(), Some("li@factory.example"));
    assert_eq!(
        events[0].attachments[0].locator.as_deref(),
        Some("gmail://m-1/att-1")
    );
    let bytes = connector
        .fetch_attachment(&tenant, "m-1", "att-1", secrets.as_ref())
        .await
        .expect("fetch attachment");
    assert_eq!(bytes, b"PDF-CONTENT!");

    // Parse Pub/Sub push & trigger incremental history pull
    let push_json = json!({
        "message": {
            "data": STANDARD.encode(r#"{"emailAddress":"buyer@northwind.example","historyId":"1050"}"#),
            "messageId": "ps-42"
        }
    });
    let push = parse_pubsub_push(push_json.to_string().as_bytes(), &tenant, t0).expect("pubsub");
    assert_eq!(push.history_id, "1050");

    mount_gmail_history_delta_mocks(&server).await;
    let inc = rt.handle_hint(&push.hint).await.expect("history pull");
    assert!(matches!(inc, SyncOutcome::Synced { emitted: 1, .. }));
    assert_eq!(sink.events_for_tenant(&tenant).len(), 2);

    // Simulate expired historyId -> 404 recovers transparently back to fresh backfill
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/users/me/profile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "emailAddress": "buyer@northwind.example",
            "historyId": "2000"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/users/me/history"))
        .respond_with(ResponseTemplate::new(404).set_body_string("historyId too old"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/users/me/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "messages": [] })))
        .mount(&server)
        .await;

    let recovered = rt.sync_once(&tenant).await.expect("404 history recovery");
    assert!(matches!(recovered, SyncOutcome::Synced { emitted: 0, .. }));
}

async fn mount_gmail_watch_and_send_mocks(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/users/me/watch"))
        .and(body_string_contains("projects/demo/topics/mail"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "historyId": "3000",
            "expiration": "1797600000000"
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/users/me/messages/send"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "sent-901",
            "threadId": "thr-77"
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/users/me/stop"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
}

#[tokio::test]
async fn gmail_watch_rate_limit_and_mime_send_actions() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 11, 12, 0, 0);
    let tenant = TenantKey::owner("gmail-actions");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "ya29.act")
        .await
        .expect("secret");
    mount_gmail_watch_and_send_mocks(&server).await;

    let connector = Arc::new(
        GmailConnector::new(
            GmailConnectorConfig::new()
                .with_api_base_url(server.uri())
                .with_default_target(
                    GmailTargetConfig::new()
                        .with_account_email("ops@example.com")
                        .with_pubsub_topic("projects/demo/topics/mail"),
                ),
        )
        .expect("connector")
        .with_clock(Arc::new(ManualGmailClock::new(t0))),
    );

    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state.clone(),
        secrets.clone(),
        sink,
    )
    .with_clock(Arc::new(ManualClock::new(t0)));
    rt.register_watch_connector(connector.clone() as Arc<dyn WatchConnector>)
        .expect("reg watch");
    rt.register_action_connector(connector.clone() as Arc<dyn ActionConnector>)
        .expect("reg action");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let w = rt.ensure_watch(&tenant).await.expect("ensure watch");
    assert!(matches!(w, WatchOutcome::Renewed { .. }));

    let req = ActionRequest::new(
        tenant.clone(),
        "draft-901",
        "reply_thread",
        json!({
            "to": ["li@factory.example"],
            "subject": "Re: PO-104",
            "body_text": "Plain fallback",
            "body_html": "<p>Approved</p>",
            "thread_id": "thr-77",
            "in_reply_to": "<msg1@factory.example>"
        }),
    )
    .with_attachment(ActionAttachment::Inline {
        filename: "note.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        data_base64: STANDARD.encode(b"ok"),
    });

    let exec = rt.execute_action("gmail", &req).await.expect("send reply");
    assert_eq!(exec.receipt().external_id.as_deref(), Some("sent-901"));

    rt.stop_watch(&tenant).await.expect("stop watch");
    assert!(state.get_watch(&tenant).await.expect("watch").is_none());

    // Verify 429 rate-limit classification puts connection into Warn deferral
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/users/me/profile"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "45")
                .set_body_string("rateLimitExceeded"),
        )
        .mount(&server)
        .await;
    let mut rt_ingest = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state,
        secrets,
        Arc::new(InMemoryEventSink::new()),
    )
    .with_clock(Arc::new(ManualClock::new(t0)));
    rt_ingest.register_connector(connector).expect("reg ingest");
    rt_ingest
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");
    let rate_res = rt_ingest.sync_once(&tenant).await.expect("429");
    assert!(matches!(
        rate_res,
        SyncOutcome::Failed { health, .. } if health.status == HealthStatus::Warn
    ));
}
