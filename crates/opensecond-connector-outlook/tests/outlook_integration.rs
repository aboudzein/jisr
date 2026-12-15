//! Integration tests for `opensecond-connector-outlook` covering delta sync, webhook security, watches, and idempotent mail/calendar actions.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opensecond_connector_core::{
    ActionAttachment, ActionConnector, ActionRequest, SecretStore, SignalKind, TenantKey,
    Timestamp, WatchConnector,
};
use opensecond_connector_outlook::{
    ManualOutlookClock, OutlookConnector, OutlookConnectorConfig, OutlookNotificationKind,
    OutlookTargetConfig, parse_notifications, validate_handshake,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, RuntimeConfig, SyncOutcome, WatchOutcome,
};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount_outlook_sync_and_sub_mocks(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mail": "ops@northwind.example"
        })))
        .mount(server)
        .await;

    let page2_url = format!("{}/delta-page-2", server.uri());
    Mock::given(method("GET"))
        .and(path("/me/mailFolders/Inbox/messages/delta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{
                "id": "om-1",
                "conversationId": "conv-1",
                "subject": "Sample Shipment",
                "body": { "contentType": "HTML", "content": "<p>Shipped today</p>" },
                "from": { "emailAddress": { "address": "Vendor@Mill.Example" } },
                "receivedDateTime": "2026-12-12T07:55:00Z",
                "attachments": [{
                    "id": "oa-1",
                    "name": "invoice.pdf",
                    "contentType": "application/pdf",
                    "size": 100
                }]
            }],
            "@odata.nextLink": page2_url
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/delta-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{
                "id": "om-2",
                "conversationId": "conv-1",
                "subject": "Re: Sample Shipment",
                "body": { "contentType": "Text", "content": "Received tracking." }
            }],
            "@odata.deltaLink": format!("{}/delta-next", server.uri())
        })))
        .mount(server)
        .await;

    let att_b64 = STANDARD.encode(b"PDF-OUTLOOK");
    Mock::given(method("GET"))
        .and(path("/me/messages/om-1/attachments/oa-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "contentBytes": att_b64
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/subscriptions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "sub-ms-1"
        })))
        .mount(server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/subscriptions/sub-ms-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "sub-ms-1"
        })))
        .mount(server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/subscriptions/sub-ms-1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
}

fn assert_outlook_webhooks(tenant: &TenantKey, t0: Timestamp) {
    assert_eq!(
        validate_handshake(" hello-token ").expect("handshake"),
        "hello-token"
    );
    let forged = json!({
        "value": [{ "subscriptionId": "sub-ms-1", "clientState": "wrong-secret" }]
    });
    assert!(
        parse_notifications(
            forged.to_string().as_bytes(),
            Some("state-secret"),
            tenant,
            t0,
        )
        .is_err()
    );

    let valid_hook = json!({
        "value": [
            { "subscriptionId": "sub-ms-1", "clientState": "state-secret", "resourceData": { "id": "om-3" } },
            { "subscriptionId": "sub-ms-1", "clientState": "state-secret", "lifecycleEvent": "reauthorizationRequired" }
        ]
    });
    let parsed = parse_notifications(
        valid_hook.to_string().as_bytes(),
        Some("state-secret"),
        tenant,
        t0,
    )
    .expect("valid hook");
    assert_eq!(parsed.len(), 2);
    assert!(matches!(
        parsed[0].kind,
        OutlookNotificationKind::Change { .. }
    ));
    assert!(
        matches!(parsed[1].kind, OutlookNotificationKind::Lifecycle(ref s) if s == "reauthorizationRequired")
    );
    assert!(parsed[0].hint.is_some());
}

#[tokio::test]
async fn outlook_delta_sync_webhooks_and_subscription_lifecycle() {
    let server = MockServer::start().await;
    let t0 = Timestamp::from_ymdhms(2026, 12, 12, 8, 0, 0);
    let tenant = TenantKey::new("org_northwind", "outlook-ops");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "ms.graph.token")
        .await
        .expect("secret");
    mount_outlook_sync_and_sub_mocks(&server).await;

    let clock = Arc::new(ManualOutlookClock::new(t0));
    let connector = Arc::new(
        OutlookConnector::new(
            OutlookConnectorConfig::new()
                .with_graph_base_url(server.uri())
                .with_default_target(
                    OutlookTargetConfig::new()
                        .with_webhook(
                            "https://hooks.example.com/outlook",
                            Some("state-secret".to_owned()),
                        )
                        .with_subscription_ttl_secs(10_000),
                ),
        )
        .expect("connector")
        .with_clock(clock),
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
    rt.register_connector(connector.clone())
        .expect("reg ingest");
    rt.register_watch_connector(connector.clone() as Arc<dyn WatchConnector>)
        .expect("reg watch");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "outlook"))
        .expect("bind");

    let synced = rt.sync_once(&tenant).await.expect("delta sync");
    assert!(matches!(
        synced,
        SyncOutcome::Synced {
            emitted: 2,
            pages: 2,
            ..
        }
    ));
    let evs = sink.events_for_tenant(&tenant);
    assert_eq!(evs[0].kind, SignalKind::Message);
    assert_eq!(evs[0].body, "Shipped today");
    assert_eq!(evs[0].sender_key.as_deref(), Some("vendor@mill.example"));
    assert_eq!(
        connector
            .fetch_attachment(&tenant, "om-1", "oa-1", secrets.as_ref())
            .await
            .expect("att"),
        b"PDF-OUTLOOK"
    );

    assert_outlook_webhooks(&tenant, t0);

    let w = rt.ensure_watch(&tenant).await.expect("ensure watch");
    assert!(matches!(w, WatchOutcome::Renewed { .. }));
    rt.stop_watch(&tenant).await.expect("stop watch");
}

async fn mount_draft_and_upload_mocks(server: &MockServer, send_calls: Arc<AtomicUsize>) {
    Mock::given(method("GET"))
        .and(path("/me/messages"))
        .and(query_param("$top", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/me/messages"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "draft-1",
            "conversationId": "conv-9",
            "isDraft": true
        })))
        .mount(server)
        .await;

    let upload_url = format!("{}/upload-session/1", server.uri());
    Mock::given(method("POST"))
        .and(path("/me/messages/draft-1/attachments/createUploadSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uploadUrl": upload_url
        })))
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/upload-session/1"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/me/messages/draft-1/send"))
        .respond_with(move |_req: &wiremock::Request| {
            send_calls.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(202)
        })
        .mount(server)
        .await;
}

#[tokio::test]
async fn outlook_idempotent_draft_send_resumes_already_sent_and_uploads_large_attachment() {
    let server = MockServer::start().await;
    let send_calls = Arc::new(AtomicUsize::new(0));

    let tenant = TenantKey::owner("outlook-send");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "ms.send.tok")
        .await
        .expect("secret");
    mount_draft_and_upload_mocks(&server, send_calls.clone()).await;

    let connector = Arc::new(
        OutlookConnector::new(
            OutlookConnectorConfig::new()
                .with_graph_base_url(server.uri())
                .with_default_target(
                    OutlookTargetConfig::new().with_mailbox_email("buyer@northwind.example"),
                ),
        )
        .expect("connector"),
    );

    let big_bytes = vec![b'A'; 3_100_000];
    let req = ActionRequest::new(
        tenant.clone(),
        "po-send-100",
        "send_message",
        json!({
            "to": ["mill@factory.example"],
            "subject": "PO-100 Large Tech Pack",
            "body_html": "<p>Attached</p>"
        }),
    )
    .with_attachment(ActionAttachment::Inline {
        filename: "techpack.bin".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        data_base64: STANDARD.encode(&big_bytes),
    });

    let first = connector
        .execute(&req, secrets.as_ref())
        .await
        .expect("send 1");
    assert_eq!(first.external_id.as_deref(), Some("draft-1"));
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);

    // Step 2: Simulate retry where Sent Items already has the internetMessageId (!isDraft)
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/me/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{
                "id": "sent-item-99",
                "conversationId": "conv-9",
                "isDraft": false
            }]
        })))
        .mount(&server)
        .await;

    let resumed = connector
        .execute(
            &ActionRequest::new(
                tenant,
                "po-send-100",
                "send_message",
                json!({ "to": ["mill@factory.example"], "subject": "PO-100 Large Tech Pack" }),
            ),
            secrets.as_ref(),
        )
        .await
        .expect("resumed");
    assert_eq!(resumed.external_id.as_deref(), Some("sent-item-99"));
    assert_eq!(resumed.metadata.get("resumed"), Some(&json!(true)));
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);
}
