//! Offline integration tests for `opensecond-connector-google-drive` using `wiremock`.

#![expect(
    clippy::too_many_lines,
    reason = "each test is one end-to-end scenario meant to read top to bottom"
)]

use std::sync::Arc;

use opensecond_connector_core::{
    ActionConnector, ActionRequest, DiscoveryConnector, IngestConnector, RetryDirective,
    SignalKind, TenantKey, Timestamp,
};
use opensecond_connector_google_drive::{
    DRIVE_READONLY_SCOPE, DriveCursor, GoogleDriveConnector, GoogleDriveConnectorConfig,
    GoogleDriveTargetConfig, google_drive_oauth_provider,
};
use opensecond_connector_oauth::{
    InMemoryOAuthStore, LocalAesGcmCipher, ManualOAuthClock, OAuthManager, OAuthSecretStore,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, RuntimeConfig, SyncOutcome,
};
use serde_json::{Value, json};
use wiremock::matchers::{
    body_partial_json, body_string_contains, header, header_regex, method, path, query_param,
    query_param_contains,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FOLDER_MIME: &str = "application/vnd.google-apps.folder";

fn tenant() -> TenantKey {
    TenantKey::new("org_maplewood", "drive-dana")
}

fn secrets_with_token(tenant: &TenantKey) -> InMemorySecretStore {
    let secrets = InMemorySecretStore::new();
    secrets.insert(tenant, "oauth_access_token", "ya29.drive");
    secrets
}

fn connector(server: &MockServer, target: GoogleDriveTargetConfig) -> GoogleDriveConnector {
    GoogleDriveConnector::new(
        GoogleDriveConnectorConfig::new()
            .with_base_url(server.uri())
            .with_default_target(target),
    )
    .expect("connector")
}

fn file_json(id: &str, name: &str, parent: &str, version: u32) -> Value {
    json!({
        "id": id,
        "name": name,
        "mimeType": "application/vnd.google-apps.document",
        "parents": [parent],
        "modifiedTime": "2026-12-11T15:00:00.000Z",
        "version": version.to_string(),
        "webViewLink": format!("https://docs.example.com/{id}"),
        "lastModifyingUser": { "displayName": "Dana Reyes", "emailAddress": "DANA@example.com" }
    })
}

async fn mount_about(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/about"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": { "displayName": "Dana Reyes", "emailAddress": "dana@example.com" }
        })))
        .mount(server)
        .await;
}

async fn mount_folder_lookup(server: &MockServer, name: &str, id: &str) {
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param(
            "q",
            format!("mimeType='{FOLDER_MIME}' and trashed=false and name='{name}'"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "files": [{ "id": id }] })))
        .mount(server)
        .await;
}

async fn mount_start_token(server: &MockServer, token: &str) {
    Mock::given(method("GET"))
        .and(path("/changes/startPageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "startPageToken": token })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn scoped_backfill_then_changes_pagination_and_expired_token_reset() {
    let server = MockServer::start().await;
    let tenant = tenant();
    mount_about(&server).await;
    mount_folder_lookup(&server, "Documents", "fld-docs").await;
    mount_folder_lookup(&server, "Receipts", "fld-rcpt").await;
    mount_start_token(&server, "100").await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param(
            "q",
            format!(
                "trashed=false and mimeType!='{FOLDER_MIME}' and ('fld-docs' in parents or 'fld-rcpt' in parents)"
            ),
        ))
        .and(query_param("orderBy", "modifiedTime desc"))
        .and(query_param("pageSize", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [
                file_json("doc-new", "Vancouver packing list", "fld-docs", 7),
                file_json("doc-old", "Costco receipt", "fld-rcpt", 3)
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "100"))
        .and(query_param("includeRemoved", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nextPageToken": "101",
            "changes": [
                { "changeType": "file", "fileId": "doc-new", "removed": false,
                  "file": file_json("doc-new", "Vancouver packing list", "fld-docs", 8) },
                { "changeType": "file", "fileId": "out-1", "removed": false,
                  "file": file_json("out-1", "Unrelated", "fld-other", 1) },
                { "changeType": "file", "fileId": "fld-docs", "removed": false,
                  "file": { "id": "fld-docs", "name": "Documents", "mimeType": FOLDER_MIME, "parents": ["root"] } },
                { "changeType": "file", "fileId": "gone-1", "removed": true, "time": "2026-12-11T16:00:00Z" },
                { "changeType": "drive", "driveId": "shared-1" }
            ]
        })))
        .mount(&server)
        .await;
    let mut trashed = file_json("doc-old", "Costco receipt", "fld-rcpt", 4);
    trashed["trashed"] = json!(true);
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "newStartPageToken": "102",
            "changes": [{ "changeType": "file", "fileId": "doc-old", "removed": false, "file": trashed }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "102"))
        .respond_with(ResponseTemplate::new(404).set_body_string("pageToken not found"))
        .mount(&server)
        .await;

    let drive = Arc::new(connector(
        &server,
        GoogleDriveTargetConfig::new()
            .with_folders(["Documents", "Receipts"])
            .with_initial_backfill(2),
    ));
    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state.clone(),
        Arc::new(secrets_with_token(&tenant)),
        sink.clone(),
    );
    rt.register_connector(drive.clone()).expect("register");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "google-drive"))
        .expect("bind");

    // First pull: startPageToken snapshot + bounded backfill, oldest first.
    let first = rt.sync_once(&tenant).await.expect("initial");
    assert!(matches!(first, SyncOutcome::Synced { emitted: 2, .. }));
    let events = sink.events_for_tenant(&tenant);
    assert_eq!(events[0].external_id, "doc-old:v3");
    assert_eq!(events[1].external_id, "doc-new:v7");
    assert_eq!(events[1].kind, SignalKind::Document);
    assert_eq!(events[1].account, "dana@example.com");
    assert_eq!(events[1].sender_key.as_deref(), Some("dana@example.com"));
    assert_eq!(
        events[1].headers.get("change_type").map(String::as_str),
        Some("backfill")
    );
    let cursor = state.cursor_snapshot(&tenant).expect("cursor");
    assert_eq!(
        DriveCursor::decode(Some(&cursor)).expect("decode"),
        Some(DriveCursor::new("100"))
    );

    // Second pull drains two change pages: out-of-scope, folder, removed, and drive changes are skipped.
    let second = rt.sync_once(&tenant).await.expect("changes");
    assert!(matches!(second, SyncOutcome::Synced { emitted: 2, .. }));
    let events = sink.events_for_tenant(&tenant);
    assert_eq!(events.len(), 4);
    assert_eq!(events[2].external_id, "doc-new:v8");
    assert_eq!(
        events[2].headers.get("change_type").map(String::as_str),
        Some("updated")
    );
    assert_eq!(events[3].external_id, "doc-old:v4:trashed");
    let cursor = state.cursor_snapshot(&tenant).expect("cursor");
    assert_eq!(
        DriveCursor::decode(Some(&cursor)).expect("decode"),
        Some(DriveCursor::new("102"))
    );

    // An expired page token resets to a fresh startPageToken and re-runs the backfill;
    // already-seen file versions are deduplicated by the runtime.
    server.reset().await;
    mount_folder_lookup(&server, "Documents", "fld-docs").await;
    mount_start_token(&server, "200").await;
    Mock::given(method("GET"))
        .and(path("/changes"))
        .respond_with(ResponseTemplate::new(410))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("orderBy", "modifiedTime desc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [file_json("doc-new", "Vancouver packing list", "fld-docs", 8)]
        })))
        .mount(&server)
        .await;
    let third = rt.sync_once(&tenant).await.expect("reset");
    assert!(matches!(
        third,
        SyncOutcome::Synced {
            emitted: 0,
            deduped: 1,
            ..
        }
    ));
    let cursor = state.cursor_snapshot(&tenant).expect("cursor");
    assert_eq!(
        DriveCursor::decode(Some(&cursor)).expect("decode"),
        Some(DriveCursor::new("200"))
    );
}

#[tokio::test]
async fn unscoped_changes_emit_removed_tombstones_and_classify_errors() {
    let server = MockServer::start().await;
    let tenant = tenant();
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "55"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "newStartPageToken": "56",
            "changes": [{ "changeType": "file", "fileId": "gone-1", "removed": true, "time": "2026-12-11T16:00:00Z" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "56"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "30"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/changes"))
        .and(query_param("pageToken", "57"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let drive = connector(
        &server,
        GoogleDriveTargetConfig::new().with_account_email("DANA@example.com"),
    );
    let secrets = secrets_with_token(&tenant);
    let now = Timestamp::now();
    let start = DriveCursor::new("55").encode(now).expect("encode");
    let batch = drive
        .pull(&tenant, Some(&start), &secrets)
        .await
        .expect("pull");
    assert!(!batch.has_more);
    assert_eq!(batch.events.len(), 1);
    assert_eq!(batch.events[0].account, "dana@example.com");
    assert_eq!(
        batch.events[0].external_id,
        "gone-1:removed:2026-12-11T16:00:00Z"
    );

    let next = batch.next_cursor.expect("cursor");
    let err = drive
        .pull(&tenant, Some(&next), &secrets)
        .await
        .expect_err("rate limited");
    assert_eq!(
        err.directive,
        RetryDirective::RateLimited {
            retry_after_secs: 30
        }
    );

    let auth = DriveCursor::new("57").encode(now).expect("encode");
    let err = drive
        .pull(&tenant, Some(&auth), &secrets)
        .await
        .expect_err("unauthorized");
    assert_eq!(err.directive, RetryDirective::AuthExpired);

    let missing = InMemorySecretStore::new();
    let err = drive
        .pull(&tenant, Some(&auth), &missing)
        .await
        .expect_err("no token");
    assert_eq!(err.directive, RetryDirective::AuthExpired);
}

#[tokio::test]
async fn read_list_and_search_actions() {
    let server = MockServer::start().await;
    let tenant = tenant();
    Mock::given(method("GET"))
        .and(path("/files/doc-1"))
        .and(query_param_contains("fields", "mimeType"))
        .respond_with(ResponseTemplate::new(200).set_body_json(file_json(
            "doc-1",
            "Thanksgiving menu",
            "fld-docs",
            2,
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files/doc-1/export"))
        .and(query_param("mimeType", "text/plain"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Turkey, stuffing, pumpkin pie"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files/pdf-1"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0x25_u8; 64]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files/pdf-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "pdf-1", "name": "W-2 2026.pdf", "mimeType": "application/pdf", "size": "64"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param(
            "q",
            "trashed=false and fullText contains 'Dana\\'s W-2' and 'fld-tax' in parents",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{ "id": "pdf-1", "name": "W-2 2026.pdf", "mimeType": "application/pdf" }],
            "nextPageToken": "p2"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("q", "trashed=false and name contains 'receipt'"))
        .and(query_param("orderBy", "modifiedTime desc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{ "id": "r-1", "name": "Costco receipt" }, { "id": "r-2", "name": "Home Depot receipt" }]
        })))
        .mount(&server)
        .await;

    let drive = connector(
        &server,
        GoogleDriveTargetConfig::new().with_max_content_bytes(16),
    );
    let secrets = secrets_with_token(&tenant);

    let read = drive
        .execute(
            &ActionRequest::new(
                tenant.clone(),
                "read-1",
                "read_file",
                json!({ "file_id": "doc-1" }),
            ),
            &secrets,
        )
        .await
        .expect("read doc");
    assert_eq!(read.external_id.as_deref(), Some("doc-1"));
    assert_eq!(read.metadata["content"], json!("Turkey, stuffing"));
    assert_eq!(read.metadata["truncated"], json!(true));
    assert_eq!(read.metadata["action_group"], json!("read_files"));

    let pdf = drive
        .execute(
            &ActionRequest::new(
                tenant.clone(),
                "read-2",
                "read_file",
                json!({ "file_id": "pdf-1" }),
            ),
            &secrets,
        )
        .await
        .expect("read pdf");
    assert_eq!(
        pdf.metadata["content_base64"],
        json!("JSUlJSUlJSUlJSUlJSUlJQ==")
    );
    assert!(!pdf.metadata.contains_key("content"));

    let found = drive
        .execute(
            &ActionRequest::new(
                tenant.clone(),
                "search-1",
                "search_files",
                json!({ "text": "Dana's W-2", "folder_id": "fld-tax" }),
            ),
            &secrets,
        )
        .await
        .expect("search");
    assert_eq!(found.metadata["count"], json!(1));
    assert_eq!(found.metadata["next_page_token"], json!("p2"));

    let listed = drive
        .execute(
            &ActionRequest::new(
                tenant.clone(),
                "list-1",
                "list_files",
                json!({ "query": "receipt" }),
            ),
            &secrets,
        )
        .await
        .expect("list");
    assert_eq!(
        listed.metadata["files"][1]["name"],
        json!("Home Depot receipt")
    );

    let bad = drive
        .execute(
            &ActionRequest::new(tenant, "x-1", "delete_forever", json!({})),
            &secrets,
        )
        .await
        .expect_err("unsupported");
    assert_eq!(bad.directive, RetryDirective::Fatal);
}

#[tokio::test]
async fn write_share_and_trash_actions_through_runtime() {
    let server = MockServer::start().await;
    let tenant = tenant();
    // First idempotency lookup finds nothing, so the doc is created via multipart upload.
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param_contains("q", "appProperties has"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "files": [] })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/upload/files"))
        .and(query_param("uploadType", "multipart"))
        .and(header_regex(
            "content-type",
            "^multipart/related; boundary=opensecond-",
        ))
        .and(body_string_contains(
            "\"mimeType\":\"application/vnd.google-apps.document\"",
        ))
        .and(body_string_contains("\"parents\":[\"fld-docs\"]"))
        .and(body_string_contains("opensecond_idem"))
        .and(body_string_contains("Hiking boots"))
        .respond_with(ResponseTemplate::new(200).set_body_json(file_json(
            "doc-trip",
            "Vancouver packing list",
            "fld-docs",
            1,
        )))
        .expect(1)
        .mount(&server)
        .await;
    // A retried create (new runtime receipt store, same key) finds the earlier doc instead.
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param_contains("q", "appProperties has"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [file_json("doc-trip", "Vancouver packing list", "fld-docs", 1)]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/upload/files/doc-trip"))
        .and(body_string_contains("Rain jacket"))
        .respond_with(ResponseTemplate::new(200).set_body_json(file_json(
            "doc-trip",
            "Vancouver packing list",
            "fld-docs",
            2,
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/files/doc-trip/permissions"))
        .and(query_param("sendNotificationEmail", "false"))
        .and(body_partial_json(
            json!({ "type": "user", "role": "writer", "emailAddress": "sam@example.com" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "perm-9", "role": "writer", "emailAddress": "sam@example.com"
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/files/doc-trip"))
        .and(body_partial_json(json!({ "trashed": true })))
        .and(header("authorization", "Bearer ya29.drive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "doc-trip", "name": "Vancouver packing list", "trashed": true
        })))
        .mount(&server)
        .await;

    let drive = Arc::new(connector(&server, GoogleDriveTargetConfig::new()));
    let secrets = Arc::new(secrets_with_token(&tenant));
    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::default(),
        Arc::new(InMemoryStateStore::new()),
        secrets.clone(),
        Arc::new(InMemoryEventSink::new()),
    );
    rt.register_action_connector(drive.clone() as Arc<dyn ActionConnector>)
        .expect("register");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "google-drive"))
        .expect("bind");

    let create = ActionRequest::new(
        tenant.clone(),
        "trip-doc-1",
        "create_doc",
        json!({ "name": "Vancouver packing list", "folder_id": "fld-docs", "content": "Hiking boots\nFleece" }),
    );
    let created = rt
        .execute_action("google-drive", &create)
        .await
        .expect("create");
    assert_eq!(created.receipt().external_id.as_deref(), Some("doc-trip"));
    assert_eq!(
        created.receipt().metadata["action_group"],
        json!("write_files")
    );

    // Calling the connector directly (bypassing the runtime receipt cache) hits the Drive-side
    // idempotency lookup and never uploads twice.
    let retried = drive
        .execute(&create, secrets.as_ref())
        .await
        .expect("retry");
    assert_eq!(retried.external_id.as_deref(), Some("doc-trip"));
    assert_eq!(retried.metadata["deduplicated"], json!(true));

    let updated = rt
        .execute_action(
            "google-drive",
            &ActionRequest::new(
                tenant.clone(),
                "trip-doc-2",
                "update_doc",
                json!({ "file_id": "doc-trip", "content": "Rain jacket" }),
            ),
        )
        .await
        .expect("update");
    assert_eq!(
        updated.receipt().metadata["file"]["name"],
        json!("Vancouver packing list")
    );

    let shared = rt
        .execute_action(
            "google-drive",
            &ActionRequest::new(
                tenant.clone(),
                "trip-share-1",
                "share_file",
                json!({ "file_id": "doc-trip", "email": "sam@example.com", "role": "writer", "send_notification": false }),
            ),
        )
        .await
        .expect("share");
    assert_eq!(shared.receipt().external_id.as_deref(), Some("perm-9"));
    assert_eq!(
        shared.receipt().metadata["action_group"],
        json!("share_files")
    );

    let bad_role = drive
        .execute(
            &ActionRequest::new(
                tenant.clone(),
                "trip-share-2",
                "share_file",
                json!({ "file_id": "doc-trip", "email": "sam@example.com", "role": "owner" }),
            ),
            secrets.as_ref(),
        )
        .await
        .expect_err("owner role rejected");
    assert_eq!(bad_role.directive, RetryDirective::Fatal);

    let trashed = rt
        .execute_action(
            "google-drive",
            &ActionRequest::new(
                tenant,
                "trip-trash-1",
                "trash_file",
                json!({ "file_id": "doc-trip" }),
            ),
        )
        .await
        .expect("trash");
    assert_eq!(trashed.receipt().metadata["file"]["trashed"], json!(true));
    assert_eq!(
        trashed.receipt().metadata["action_group"],
        json!("delete_files")
    );
}

#[tokio::test]
async fn discovery_summarizes_top_level_folders() {
    let server = MockServer::start().await;
    let tenant = tenant();
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("q", "'root' in parents and trashed=false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [
                { "id": "fld-docs", "name": "Documents", "mimeType": FOLDER_MIME },
                { "id": "fld-rcpt", "name": "Receipts", "mimeType": FOLDER_MIME },
                { "id": "f-1", "name": "Resume.pdf", "mimeType": "application/pdf" }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("q", "'fld-docs' in parents and trashed=false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{ "id": "a" }, { "id": "b" }, { "id": "c" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param("q", "'fld-rcpt' in parents and trashed=false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{ "id": "d" }], "nextPageToken": "more"
        })))
        .mount(&server)
        .await;

    let drive = connector(&server, GoogleDriveTargetConfig::new());
    let summary = drive
        .discover(&tenant, &secrets_with_token(&tenant))
        .await
        .expect("discover");
    summary.validate().expect("valid summary");
    assert_eq!(
        summary.summary,
        "Found 2 top-level folders (Documents, Receipts) and 1 file"
    );
    assert_eq!(summary.counts.get("folder"), Some(&2));
    assert_eq!(summary.counts.get("file"), Some(&1));
    assert_eq!(summary.items[0].metadata["item_count"], json!(3));
    assert_eq!(summary.items[1].metadata["item_count_capped"], json!(true));
}

#[tokio::test]
async fn oauth_manager_refreshes_token_before_drive_calls() {
    let server = MockServer::start().await;
    let tenant = tenant();
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ya29.stale",
            "refresh_token": "rt-1",
            "expires_in": 60,
            "scope": DRIVE_READONLY_SCOPE
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ya29.fresh",
            "expires_in": 3600,
            "scope": DRIVE_READONLY_SCOPE
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/about"))
        .and(header("authorization", "Bearer ya29.fresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": { "emailAddress": "dana@example.com" }
        })))
        .mount(&server)
        .await;

    let mut provider = google_drive_oauth_provider(
        "client-123",
        "client-secret",
        "https://app.example.com/oauth/callback",
        [DRIVE_READONLY_SCOPE],
    );
    provider.token_url = format!("{}/token", server.uri());
    let clock = Arc::new(ManualOAuthClock::new(Timestamp::from_ymdhms(
        2026, 12, 10, 10, 0, 0,
    )));
    let mut manager = OAuthManager::new(
        Arc::new(InMemoryOAuthStore::new()),
        Arc::new(LocalAesGcmCipher::from_key([0x24_u8; 32])),
        "pod-1",
    )
    .expect("manager")
    .with_clock(clock);
    manager.register_provider(provider).expect("provider");
    manager
        .exchange_code(&tenant, "google", "code-1", None)
        .await
        .expect("exchange");

    let secrets = OAuthSecretStore::new(Arc::new(manager), InMemorySecretStore::new());
    let drive = connector(&server, GoogleDriveTargetConfig::new());
    drive
        .health_check(&tenant, &secrets)
        .await
        .expect("health check with refreshed token");
    // The refreshed token is now fresh, so a second call does not refresh again (expect(1)).
    drive
        .health_check(&tenant, &secrets)
        .await
        .expect("second health check");
}

#[tokio::test]
async fn bind_tenant_scope_applies_connection_scope() {
    let server = MockServer::start().await;
    let tenant = tenant();
    mount_about(&server).await;
    mount_start_token(&server, "1").await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param(
            "q",
            format!("mimeType='{FOLDER_MIME}' and trashed=false and name='1AbCdEfGhIjK'"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "files": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files/1AbCdEfGhIjK"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "1AbCdEfGhIjK", "mimeType": FOLDER_MIME
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files"))
        .and(query_param(
            "q",
            format!("trashed=false and mimeType!='{FOLDER_MIME}' and ('1AbCdEfGhIjK' in parents)"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [file_json("tax-1", "1099-INT", "1AbCdEfGhIjK", 1)]
        })))
        .mount(&server)
        .await;

    let drive = connector(&server, GoogleDriveTargetConfig::new());
    drive
        .bind_tenant_scope(tenant.clone(), &json!({ "folders": ["1AbCdEfGhIjK"] }))
        .expect("scope");
    assert!(
        drive
            .bind_tenant_scope(tenant.clone(), &json!({ "folders": "Taxes" }))
            .is_err()
    );
    let batch = drive
        .pull(&tenant, None, &secrets_with_token(&tenant))
        .await
        .expect("pull");
    assert_eq!(batch.events.len(), 1);
    assert_eq!(batch.events[0].external_id, "tax-1:v1");
}
