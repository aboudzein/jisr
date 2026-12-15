//! Integration tests for `opensecond-connector-google-calendar` using `wiremock`.

use std::sync::Arc;

use opensecond_connector_core::{
    ActionConnector, ActionRequest, SecretStore, SignalKind, TenantKey, Timestamp,
};
use opensecond_connector_google_calendar::{
    GoogleCalendarConnector, GoogleCalendarConnectorConfig, GoogleCalendarTargetConfig,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, RuntimeConfig, SyncOutcome,
};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup_gcal_runtime(
    api_base: String,
) -> (
    TenantKey,
    ConnectorRuntime<InMemoryStateStore, InMemorySecretStore, InMemoryEventSink>,
    Arc<InMemoryEventSink>,
) {
    let tenant = TenantKey::new("org_northwind", "gcal-alice");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .put_secret(&tenant, "oauth_access_token", "ya29.gcal")
        .await
        .expect("secret");

    let connector = Arc::new(
        GoogleCalendarConnector::new(
            GoogleCalendarConnectorConfig::new()
                .with_api_base_url(api_base)
                .with_default_target(GoogleCalendarTargetConfig::new()),
        )
        .expect("connector"),
    );

    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink.clone());
    rt.register_connector(connector.clone())
        .expect("reg ingest");
    rt.register_action_connector(connector as Arc<dyn ActionConnector>)
        .expect("reg action");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "google-calendar"))
        .expect("bind");
    (tenant, rt, sink)
}

#[tokio::test]
async fn calendar_sync_token_and_410_resync() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/calendars/primary/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "evt-1",
                "status": "confirmed",
                "summary": "Production Handover",
                "description": "Review sample approvals",
                "location": "Room B",
                "hangoutLink": "https://meet.example.com/abc",
                "updated": "2026-12-11T10:00:00Z",
                "start": { "dateTime": "2026-12-12T14:00:00Z", "timeZone": "UTC" },
                "end": { "dateTime": "2026-12-12T15:00:00Z" },
                "organizer": { "email": "Alice@Northwind.Example" },
                "attendees": [{ "email": "bob@northwind.example", "responseStatus": "accepted" }]
            }],
            "nextSyncToken": "sync-tok-1"
        })))
        .mount(&server)
        .await;

    let (tenant, rt, sink) = setup_gcal_runtime(server.uri()).await;

    let first = rt.sync_once(&tenant).await.expect("initial sync");
    assert!(matches!(first, SyncOutcome::Synced { emitted: 1, .. }));
    let evs = sink.events_for_tenant(&tenant);
    assert_eq!(evs[0].kind, SignalKind::CalendarEvent);
    assert_eq!(
        evs[0].sender_key.as_deref(),
        Some("alice@northwind.example")
    );
    assert_eq!(
        evs[0].headers.get("meeting_url").map(String::as_str),
        Some("https://meet.example.com/abc")
    );

    // 410 Gone resets expired syncToken automatically and re-fetches full feed
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/calendars/primary/events"))
        .and(query_param("syncToken", "sync-tok-1"))
        .respond_with(ResponseTemplate::new(410).set_body_string("syncToken expired"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/calendars/primary/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "evt-2",
                "summary": "Resynced Sync",
                "start": { "date": "2026-12-13" }
            }],
            "nextSyncToken": "sync-tok-2"
        })))
        .mount(&server)
        .await;

    let resynced = rt.sync_once(&tenant).await.expect("410 recovery");
    assert!(matches!(resynced, SyncOutcome::Synced { emitted: 1, .. }));
    assert_eq!(sink.events_for_tenant(&tenant).len(), 2);
}

#[tokio::test]
async fn calendar_create_update_and_cancel_actions() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/calendars/primary/events"))
        .and(query_param("conferenceDataVersion", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "evt-new-9",
            "htmlLink": "https://calendar.example.com/event?eid=9",
            "hangoutLink": "https://meet.example.com/xyz"
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/calendars/primary/events/evt-new-9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "evt-new-9"
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/calendars/primary/events/evt-new-9"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let (tenant, rt, _) = setup_gcal_runtime(server.uri()).await;

    let create_req = ActionRequest::new(
        tenant.clone(),
        "cal-create-9",
        "create_event",
        json!({
            "summary": "Design Kickoff",
            "include_meet": true,
            "start": { "dateTime": "2026-12-14T10:00:00Z" },
            "end": { "dateTime": "2026-12-14T11:00:00Z" }
        }),
    );
    let created = rt
        .execute_action("google-calendar", &create_req)
        .await
        .expect("create");
    assert_eq!(created.receipt().external_id.as_deref(), Some("evt-new-9"));
    assert!(created.receipt().completed_at_utc <= Timestamp::now().plus_secs(5));

    let upd = rt
        .execute_action(
            "google-calendar",
            &ActionRequest::new(
                tenant.clone(),
                "cal-upd-9",
                "update_event",
                json!({ "event_id": "evt-new-9", "summary": "Updated Title" }),
            ),
        )
        .await
        .expect("update");
    assert_eq!(upd.receipt().external_id.as_deref(), Some("evt-new-9"));

    let del = rt
        .execute_action(
            "google-calendar",
            &ActionRequest::new(
                tenant,
                "cal-del-9",
                "cancel_event",
                json!({ "event_id": "evt-new-9" }),
            ),
        )
        .await
        .expect("cancel");
    assert_eq!(del.receipt().external_id.as_deref(), Some("evt-new-9"));
}
