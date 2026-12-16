//! SQLite persistence of connection label, pause, snooze, and resource scope.

use opensecond_connector_core::{ConnectionMeta, StateStore, StoreError, TenantKey, Timestamp};
use opensecond_connector_sqlite::SqliteStore;
use rusqlite::{Connection, params};
use serde_json::json;

#[tokio::test]
async fn sqlite_persists_connection_lifecycle_fields_atomically() {
    let store = SqliteStore::open_in_memory().expect("open");
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
    let tenant = TenantKey::new("org_acme", "gmail-u1");

    assert_eq!(
        store.pause_connection(&tenant, None, t0).await,
        Err(StoreError::ConnectionNotFound(tenant.clone()))
    );

    let meta = ConnectionMeta::new(tenant.clone(), "gmail", t0)
        .with_label("Work inbox")
        .with_scope(json!({ "labels": ["INBOX"] }));
    store.put_connection_meta(&meta).await.expect("put");
    assert_eq!(
        store.get_connection_meta(&tenant).await.expect("get"),
        Some(meta)
    );

    store
        .pause_connection(&tenant, Some("user-7"), t0.plus_secs(10))
        .await
        .expect("pause");
    store
        .snooze_connection(&tenant, Some(t0.plus_secs(900)), t0.plus_secs(11))
        .await
        .expect("snooze");
    let scope = json!({ "labels": ["INBOX", "Receipts"], "exclude": ["Spam"] });
    let updated = store
        .set_connection_scope(&tenant, Some(&scope), t0.plus_secs(12))
        .await
        .expect("scope");

    let listed = store.list_connections(&tenant.scope).await.expect("list");
    assert_eq!(listed, vec![updated.clone()]);
    assert_eq!(updated.label.as_deref(), Some("Work inbox"));
    assert_eq!(updated.paused_at_utc, Some(t0.plus_secs(10)));
    assert_eq!(updated.paused_by.as_deref(), Some("user-7"));
    assert_eq!(updated.snoozed_until_utc, Some(t0.plus_secs(900)));
    assert_eq!(updated.scope, Some(scope));

    let resumed = store
        .resume_connection(&tenant, t0.plus_secs(20))
        .await
        .expect("resume");
    assert!(!resumed.is_paused());
    assert_eq!(resumed.snoozed_until_utc, None);
    assert_eq!(
        store.get_connection_meta(&tenant).await.expect("get"),
        Some(resumed)
    );
}

#[tokio::test]
async fn sqlite_v3_migration_upgrades_existing_connection_rows() {
    let dir = std::env::temp_dir().join(format!(
        "connectors-lifecycle-{}-{}",
        std::process::id(),
        Timestamp::now().unix_secs()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let db_path = dir.join("v2.sqlite");

    {
        // Simulate a database left at schema version 2 with one registered connection.
        let conn = Connection::open(&db_path).expect("open raw");
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL);
             INSERT INTO schema_migrations VALUES (1, 'initial_connector_schema', 0);
             INSERT INTO schema_migrations VALUES (2, 'watches_actions_and_connections', 0);
             CREATE TABLE connector_connections (
                scope TEXT NOT NULL, connection_id TEXT NOT NULL, connector_id TEXT NOT NULL,
                owner_id TEXT, account_label TEXT, enabled INTEGER NOT NULL DEFAULT 1,
                updated_at_utc INTEGER NOT NULL, PRIMARY KEY (scope, connection_id));",
        )
        .expect("v2 schema");
        conn.execute(
            "INSERT INTO connector_connections VALUES (?1, ?2, ?3, NULL, ?4, 1, ?5)",
            params![
                "org_acme",
                "slack-1",
                "slack",
                "acme.slack.com",
                1_765_000_000_i64
            ],
        )
        .expect("legacy row");
    }

    let store = SqliteStore::open(&db_path).expect("migrate");
    assert_eq!(store.schema_version().expect("version"), 3);
    let tenant = TenantKey::new("org_acme", "slack-1");
    let meta = store
        .get_connection_meta(&tenant)
        .await
        .expect("get")
        .expect("legacy row survives");
    assert_eq!(meta.account_label.as_deref(), Some("acme.slack.com"));
    assert_eq!(meta.label, None);
    assert!(!meta.is_paused());
    assert_eq!(meta.scope, None);

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
