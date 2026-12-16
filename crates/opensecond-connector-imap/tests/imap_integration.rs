//! Offline integration tests for `opensecond-connector-imap` over [`MockMailTransport`].

use std::sync::Arc;

use opensecond_connector_core::{
    ActionConnector, ActionRequest, DiscoveryConnector, IngestConnector, RetryDirective,
    SecretStore, SignalKind, TenantKey,
};
use opensecond_connector_imap::{
    ImapConfig, ImapConnector, ImapConnectorConfig, ImapCursor, ImapPreset, MockMailTransport,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, RuntimeConfig, SyncOutcome,
};
use serde_json::json;

const USER: &str = "alice@example.com";
const PASSWORD: &str = "abcd-efgh-ijkl-mnop";

fn message(n: u32, subject: &str) -> String {
    format!(
        "Message-ID: <msg-{n}@example.com>\r\n\
From: Bob Smith <bob@example.com>\r\n\
To: {USER}\r\n\
Subject: {subject}\r\n\
Date: Mon, 14 Dec 2026 09:{:02}:00 -0500\r\n\
\r\n\
Body of message {n}.\r\n",
        n % 60
    )
}

async fn secrets(tenant: &TenantKey) -> Arc<InMemorySecretStore> {
    let store = Arc::new(InMemorySecretStore::new());
    store
        .put_secret(tenant, "imap_app_password", PASSWORD)
        .await
        .expect("secret");
    store
}

fn connector(mock: &MockMailTransport, mailbox: ImapConfig) -> Arc<ImapConnector> {
    Arc::new(
        ImapConnector::with_transport(
            ImapConnectorConfig::new().with_default_target(mailbox),
            Arc::new(mock.clone()),
        )
        .expect("connector"),
    )
}

#[tokio::test]
async fn backfill_incremental_budget_and_uidvalidity_reset() {
    let tenant = TenantKey::new("org_maple", "mail-alice");
    let secrets = secrets(&tenant).await;
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    for n in 1..=5 {
        mock.deliver("INBOX", message(n, &format!("Invoice {n}")));
    }
    let mailbox = ImapConfig::preset(ImapPreset::Gmail, USER)
        .with_initial_backfill(3)
        .with_max_messages_per_pull(2);
    let conn = connector(&mock, mailbox);

    // First pull: backfill window is the newest 3 messages, budget 2 per pull.
    let first = conn.pull(&tenant, None, &*secrets).await.expect("pull 1");
    let ids: Vec<_> = first.events.iter().map(|e| e.external_id.clone()).collect();
    assert_eq!(ids, ["msg-3@example.com", "msg-4@example.com"]);
    assert!(first.has_more);
    assert_eq!(first.events[0].kind, SignalKind::Message);
    assert_eq!(first.events[0].headers["subject"], "Invoice 3");
    assert_eq!(
        first.events[0].sender_key.as_deref(),
        Some("bob@example.com")
    );

    let second = conn
        .pull(&tenant, first.next_cursor.as_ref(), &*secrets)
        .await
        .expect("pull 2");
    assert_eq!(second.events.len(), 1);
    assert_eq!(second.events[0].external_id, "msg-5@example.com");
    assert!(!second.has_more);

    // Nothing new: empty batch, cursor unchanged in substance.
    let idle = conn
        .pull(&tenant, second.next_cursor.as_ref(), &*secrets)
        .await
        .expect("idle");
    assert_eq!(idle.events, Vec::new());
    let cp = ImapCursor::decode(idle.next_cursor.as_ref())
        .expect("decode")
        .expect("cursor");
    assert_eq!(cp.folders["INBOX"].last_uid, 5);
    assert_eq!(cp.folders["INBOX"].uidvalidity, 1);

    // New mail arrives.
    mock.deliver("INBOX", message(6, "Snow day schedule"));
    let fresh = conn
        .pull(&tenant, idle.next_cursor.as_ref(), &*secrets)
        .await
        .expect("incremental");
    assert_eq!(fresh.events.len(), 1);
    assert_eq!(fresh.events[0].headers["subject"], "Snow day schedule");

    // Server rebuilds the folder: new UIDVALIDITY means re-backfill (same Message-IDs).
    mock.reset_uidvalidity("INBOX", 2);
    let reset = conn
        .pull(&tenant, fresh.next_cursor.as_ref(), &*secrets)
        .await
        .expect("reset");
    assert_eq!(reset.events[0].external_id, "msg-4@example.com");
    let cp = ImapCursor::decode(reset.next_cursor.as_ref())
        .expect("decode")
        .expect("cursor");
    assert_eq!(cp.folders["INBOX"].uidvalidity, 2);
}

#[tokio::test]
async fn runtime_sync_dedupes_and_scope_adds_folders() {
    let tenant = TenantKey::new("org_maple", "mail-alice");
    let secrets = secrets(&tenant).await;
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    mock.add_folder("Receipts", 77);
    mock.deliver("INBOX", message(1, "Hello"));
    mock.deliver("Receipts", message(2, "Costco receipt"));
    // The same message filed in two folders deduplicates by Message-ID.
    mock.deliver("Receipts", message(1, "Hello"));

    let conn = connector(&mock, ImapConfig::preset(ImapPreset::ICloud, USER));
    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let mut rt = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink.clone());
    rt.register_connector(conn.clone()).expect("register");
    rt.bind_connection(ConnectionBinding::new(tenant.clone(), "imap"))
        .expect("bind");

    let first = rt.sync_once(&tenant).await.expect("sync");
    assert!(matches!(first, SyncOutcome::Synced { emitted: 1, .. }));

    conn.bind_tenant_scope(tenant.clone(), &json!({"folders": ["INBOX", "Receipts"]}))
        .expect("scope");
    let second = rt.sync_once(&tenant).await.expect("sync scoped");
    assert!(
        matches!(
            second,
            SyncOutcome::Synced {
                emitted: 1,
                deduped: 1,
                ..
            }
        ),
        "{second:?}"
    );
    let events = sink.events_for_tenant(&tenant);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].headers["folder"], "Receipts");
    assert_eq!(events[1].metadata["uidvalidity"], json!(77));
}

#[tokio::test]
async fn send_email_and_idempotent_draft() {
    let tenant = TenantKey::owner("mail-alice");
    let secrets = secrets(&tenant).await;
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    mock.add_folder("[Gmail]/Drafts", 3);
    let conn = connector(
        &mock,
        ImapConfig::preset(ImapPreset::Gmail, USER).with_display_name("Alice Martin"),
    );

    let send_request = ActionRequest::new(
        tenant.clone(),
        "send-1",
        "send_email",
        json!({
            "to": ["bob@example.com"],
            "cc": "carol@example.com",
            "bcc": ["dave@example.com"],
            "subject": "Thursday at 9 AM works",
            "body": "See you Thursday at 9 AM at the Chicago office."
        }),
    );
    let receipt = conn.execute(&send_request, &*secrets).await.expect("send");
    let sent = mock.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].envelope_from, USER);
    assert_eq!(
        sent[0].recipients,
        ["bob@example.com", "carol@example.com", "dave@example.com"]
    );
    let raw = String::from_utf8(sent[0].raw.clone()).expect("ascii");
    assert!(raw.contains("From: Alice Martin <alice@example.com>"));
    assert!(
        !raw.contains("dave@example.com"),
        "bcc stays off the headers"
    );
    assert_eq!(
        receipt
            .external_id
            .as_deref()
            .map(|id| id.ends_with("@example.com")),
        Some(true)
    );

    let draft = ActionRequest::new(
        tenant.clone(),
        "draft-1",
        "create_draft",
        json!({ "to": "bob@example.com", "subject": "Packing list", "body": "Boots, parka, mittens." }),
    );
    let first = conn.execute(&draft, &*secrets).await.expect("draft");
    let again = conn.execute(&draft, &*secrets).await.expect("draft retry");
    assert_eq!(first.external_id, again.external_id);
    assert_eq!(again.metadata["already_existed"], json!(true));
    let drafts = mock.messages("[Gmail]/Drafts");
    assert_eq!(drafts.len(), 1, "retry must not save a second draft");
    assert_eq!(drafts[0].flags, ["\\Draft", "\\Seen"]);

    let bad = ActionRequest::new(
        tenant.clone(),
        "send-2",
        "send_email",
        json!({ "to": "bob@example.com", "subject": "x\r\nBcc: eve@example.com" }),
    );
    let err = conn.execute(&bad, &*secrets).await.expect_err("injection");
    assert_eq!(err.directive, RetryDirective::Fatal);
    assert_eq!(mock.sent().len(), 1);

    let unknown = ActionRequest::new(tenant, "x-1", "delete_mailbox", json!({}));
    assert!(conn.execute(&unknown, &*secrets).await.is_err());
}

#[tokio::test]
async fn search_mail_returns_newest_summaries() {
    let tenant = TenantKey::owner("mail-alice");
    let secrets = secrets(&tenant).await;
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    mock.deliver("INBOX", message(1, "Furnace repair receipt"));
    mock.deliver("INBOX", message(2, "Lunch?"));
    mock.deliver("INBOX", message(3, "Furnace follow-up"));
    let conn = connector(&mock, ImapConfig::preset(ImapPreset::Fastmail, USER));

    let req = ActionRequest::new(
        tenant,
        "search-1",
        "search_mail",
        json!({ "subject": "furnace", "limit": 5 }),
    );
    let receipt = conn.execute(&req, &*secrets).await.expect("search");
    assert_eq!(receipt.metadata["total_matches"], json!(2));
    let messages = receipt.metadata["messages"].as_array().expect("array");
    assert_eq!(messages[0]["subject"], "Furnace follow-up");
    assert_eq!(messages[1]["subject"], "Furnace repair receipt");
}

#[tokio::test]
async fn discovery_lists_folders_with_counts() {
    let tenant = TenantKey::owner("mail-alice");
    let secrets = secrets(&tenant).await;
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    mock.add_container("[Gmail]");
    mock.add_folder("Receipts", 5);
    mock.deliver("INBOX", message(1, "a"));
    mock.deliver("INBOX", message(2, "b"));
    mock.deliver("Receipts", message(3, "c"));
    let conn = connector(&mock, ImapConfig::preset(ImapPreset::Gmail, USER));

    let summary = conn.discover(&tenant, &*secrets).await.expect("discover");
    summary.validate().expect("valid");
    assert_eq!(
        summary.summary,
        "Found 2 folders with 3 messages (2 unread in INBOX)"
    );
    assert_eq!(summary.counts["folder"], 2);
    assert_eq!(summary.items[0].external_id, "INBOX");
    assert_eq!(summary.items[1].external_id, "Receipts");
}

#[tokio::test]
async fn credential_failures_are_auth_expired() {
    let tenant = TenantKey::owner("mail-alice");
    let mock = MockMailTransport::new().with_account(USER, PASSWORD);
    let conn = connector(&mock, ImapConfig::preset(ImapPreset::Gmail, USER));

    let empty = InMemorySecretStore::new();
    let err = conn.pull(&tenant, None, &empty).await.expect_err("missing");
    assert_eq!(err.directive, RetryDirective::AuthExpired);

    let wrong = InMemorySecretStore::new();
    wrong
        .put_secret(&tenant, "imap_app_password", "not-it")
        .await
        .expect("secret");
    let err = conn
        .health_check(&tenant, &wrong)
        .await
        .expect_err("wrong password");
    assert_eq!(err.directive, RetryDirective::AuthExpired);

    let good = secrets(&tenant).await;
    conn.health_check(&tenant, &*good).await.expect("healthy");
    assert_eq!(mock.login_counts().0, 1);

    let missing_folder = connector(
        &mock,
        ImapConfig::preset(ImapPreset::Gmail, USER).with_folders(["Nope"]),
    );
    let err = missing_folder
        .pull(&tenant, None, &*good)
        .await
        .expect_err("no folder");
    assert_eq!(err.directive, RetryDirective::Fatal);
}
