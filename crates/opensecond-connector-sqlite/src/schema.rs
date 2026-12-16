//! SQLite pragmas and versioned schema migrations for `opensecond-connector-sqlite`.

use opensecond_connector_core::{StoreError, Timestamp};
use rusqlite::{Connection, params};

const MIGRATION_V1_SQL: &str = r"
CREATE TABLE IF NOT EXISTS connector_cursors (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    token TEXT NOT NULL,
    updated_at_utc INTEGER NOT NULL,
    PRIMARY KEY (scope, connection_id)
);

CREATE TABLE IF NOT EXISTS connector_dedupe (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    source TEXT NOT NULL,
    account TEXT NOT NULL,
    external_id TEXT NOT NULL,
    seen_at_utc INTEGER NOT NULL,
    PRIMARY KEY (scope, connection_id, source, account, external_id)
);

CREATE INDEX IF NOT EXISTS idx_connector_dedupe_scope_seen
    ON connector_dedupe (scope, connection_id, seen_at_utc);

CREATE TABLE IF NOT EXISTS connector_leases (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    owner_id TEXT,
    fencing_token INTEGER NOT NULL DEFAULT 0,
    expires_at_utc INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scope, connection_id)
);

CREATE TABLE IF NOT EXISTS connector_health (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'warn', 'down', 'off')),
    last_error TEXT,
    last_synced_at_utc INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_retry_at_utc INTEGER,
    PRIMARY KEY (scope, connection_id)
);

CREATE TABLE IF NOT EXISTS connector_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    source TEXT NOT NULL,
    account TEXT NOT NULL,
    external_id TEXT NOT NULL,
    thread_key TEXT,
    sender_key TEXT,
    occurred_at_utc INTEGER NOT NULL,
    received_at_utc INTEGER NOT NULL,
    kind_json TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    body TEXT NOT NULL,
    attachments_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    UNIQUE (scope, connection_id, source, account, external_id)
);

CREATE INDEX IF NOT EXISTS idx_connector_events_tenant_seq
    ON connector_events (scope, connection_id, seq);

CREATE INDEX IF NOT EXISTS idx_connector_events_scope_thread
    ON connector_events (scope, thread_key);
";

const MIGRATION_V2_SQL: &str = r"
CREATE TABLE IF NOT EXISTS connector_watches (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    watch_id TEXT NOT NULL,
    resource_id TEXT,
    expires_at_utc INTEGER NOT NULL,
    renewed_at_utc INTEGER NOT NULL,
    metadata_json TEXT NOT NULL,
    PRIMARY KEY (scope, connection_id)
);

CREATE INDEX IF NOT EXISTS idx_connector_watches_expires
    ON connector_watches (expires_at_utc);

CREATE TABLE IF NOT EXISTS connector_action_receipts (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    external_id TEXT,
    completed_at_utc INTEGER NOT NULL,
    metadata_json TEXT NOT NULL,
    PRIMARY KEY (scope, connection_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS connector_connections (
    scope TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    connector_id TEXT NOT NULL,
    owner_id TEXT,
    account_label TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_utc INTEGER NOT NULL,
    PRIMARY KEY (scope, connection_id)
);

CREATE INDEX IF NOT EXISTS idx_connector_connections_scope_owner
    ON connector_connections (scope, owner_id);
";

const MIGRATION_V3_SQL: &str = r"
ALTER TABLE connector_connections ADD COLUMN label TEXT;
ALTER TABLE connector_connections ADD COLUMN paused_at_utc INTEGER;
ALTER TABLE connector_connections ADD COLUMN paused_by TEXT;
ALTER TABLE connector_connections ADD COLUMN snoozed_until_utc INTEGER;
ALTER TABLE connector_connections ADD COLUMN scope_json TEXT;
";

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "initial_connector_schema", MIGRATION_V1_SQL),
    (2, "watches_actions_and_connections", MIGRATION_V2_SQL),
    (3, "connection_lifecycle_and_scope", MIGRATION_V3_SQL),
];

pub(crate) fn configure_connection(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;",
    )
    .map_err(|err| StoreError::Backend(err.to_string()))
}

pub(crate) fn apply_migrations(conn: &mut Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )
    .map_err(|err| StoreError::Backend(err.to_string()))?;

    let current_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(|err| StoreError::Backend(err.to_string()))?;

    for &(version, name, sql) in MIGRATIONS {
        if version <= current_version {
            continue;
        }
        let tx = conn
            .transaction()
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        tx.execute_batch(sql)
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![version, name, Timestamp::now().unix_secs()],
        )
        .map_err(|err| StoreError::Backend(err.to_string()))?;
        tx.commit()
            .map_err(|err| StoreError::Backend(err.to_string()))?;
    }

    Ok(())
}
