//! Integration tests for `opensecond-connector-slack` covering history/replies backfill, webhook HMAC security, and Web API errors/actions.

use std::sync::Arc;

use opensecond_connector_core::{
    ActionRequest, HealthStatus, SecretStore, SignalKind, TenantKey, Timestamp,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, RuntimeConfig, SyncOutcome,
};
use opensecond_connector_slack::{
    SlackConnector, SlackConnectorConfig, SlackTargetConfig, SlackWebhookHeaders,
    SlackWebhookOutcome, compute_slack_signature, verify_and_parse_webhook,
};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup_slack_runtime(
    server: &MockServer,
) -> (
    TenantKey,
    ConnectorRuntime<InMemoryStateStore, InMemorySecretStore, InMemoryEventSink>,
    Arc<InMemoryEventSink>,
) {
    let tenant = TenantKey::new("org_northwind", "slack-supply");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "xoxb-test-token")
        .await
        .expect("secret");

    Mock::given(method("GET"))
        .and(path("/conversations.history"))
        .and(query_param("channel", "C100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true,
            "messages": [{
                "ts": "1797073100.000100",
                "user": "U_ALICE",
                "text": "Checking factory lead time",
                "reply_count": 1,
                "files": [{
                    "id": "F99",
                    "name": "bom.csv",
                    "mimetype": "text/csv",
                    "size": 512,
                    "url_private_download": "https://files.slack.com/bom.csv"
                }]
            }],
            "response_metadata": { "next_cursor": "" }
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/conversations.replies"))
        .and(query_param("channel", "C100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true,
            "messages": [
                { "ts": "1797073100.000100", "text": "Checking factory lead time" },
                { "ts": "1797073120.000200", "thread_ts": "1797073100.000100", "user": "U_BOB", "text": "14 days confirmed." }
            ]
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/chat.postMessage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true,
            "channel": "C100",
            "ts": "1797073200.000300"
        })))
        .mount(server)
        .await;

    let connector = Arc::new(
        SlackConnector::new(
            SlackConnectorConfig::new()
                .with_api_base_url(server.uri())
                .with_default_target(SlackTargetConfig::new("T01", ["C100"])),
        )
        .expect("connector"),
    );

    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink.clone());
    rt.register_connector(connector.clone())
        .expect("reg ingest");
    rt.register_action_connector(connector).expect("reg action");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "slack"))
        .expect("bind");
    (tenant, rt, sink)
}

#[tokio::test]
async fn slack_history_replies_actions_and_auth_revocation() {
    let server = MockServer::start().await;
    let (tenant, rt, sink) = setup_slack_runtime(&server).await;

    let synced = rt.sync_once(&tenant).await.expect("pull");
    assert!(matches!(synced, SyncOutcome::Synced { emitted: 2, .. }));
    let evs = sink.events_for_tenant(&tenant);
    assert_eq!(evs[0].kind, SignalKind::Message);
    assert_eq!(evs[0].attachments.len(), 1);
    assert_eq!(evs[1].thread_key.as_deref(), Some("C100:1797073100.000100"));

    // Outbound reply_thread
    let sent = rt
        .execute_action(
            "slack",
            &ActionRequest::new(
                tenant.clone(),
                "slack-reply-1",
                "reply_thread",
                json!({ "channel": "C100", "thread_ts": "1797073100.000100", "text": "Locked in." }),
            ),
        )
        .await
        .expect("post reply");
    assert_eq!(
        sent.receipt().external_id.as_deref(),
        Some("C100:1797073200.000300")
    );

    // Slack 200 `{ ok: false, error: "token_revoked" }` transitions connection to Down!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/conversations.history"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": false,
            "error": "token_revoked"
        })))
        .mount(&server)
        .await;

    let revoked = rt.sync_once(&tenant).await.expect("sync revoked");
    assert!(matches!(
        revoked,
        SyncOutcome::Failed { health, .. } if health.status == HealthStatus::Down
    ));
}

#[test]
fn slack_webhook_hmac_verification_and_tamper_rejection() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 12, 11, 0, 0);
    let tenant = TenantKey::new("org_northwind", "slack-supply");
    let secret = b"slack-signing-secret-xyz";
    let ts_str = t0.unix_secs().to_string();
    let challenge_body = br#"{"type":"url_verification","challenge":"chall-88"}"#;
    let sig = compute_slack_signature(secret, &ts_str, challenge_body).expect("sig");
    let ch = verify_and_parse_webhook(
        secret,
        &tenant,
        SlackWebhookHeaders::new(Some(&sig), Some(&ts_str)),
        challenge_body,
        t0,
        300,
    )
    .expect("challenge ok");
    assert_eq!(ch, SlackWebhookOutcome::Challenge("chall-88".to_owned()));

    let ev_body = br#"{"type":"event_callback","team_id":"T01","event_id":"Ev1","event":{"type":"message","channel":"C100","ts":"1797073300.000400","user":"U_BOB","text":"Ping"}}"#;
    let ev_sig = compute_slack_signature(secret, &ts_str, ev_body).expect("sig");
    let parsed_ev = verify_and_parse_webhook(
        secret,
        &tenant,
        SlackWebhookHeaders::new(Some(&ev_sig), Some(&ts_str)),
        ev_body,
        t0,
        300,
    )
    .expect("event ok");
    assert!(matches!(
        parsed_ev,
        SlackWebhookOutcome::Event { event: Some(_), .. }
    ));

    assert!(
        verify_and_parse_webhook(
            secret,
            &tenant,
            SlackWebhookHeaders::new(Some(&ev_sig), Some(&ts_str)),
            br#"{"type":"event_callback","tampered":true}"#,
            t0,
            300,
        )
        .is_err()
    );
}
