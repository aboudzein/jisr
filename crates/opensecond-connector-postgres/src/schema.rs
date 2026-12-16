//! Idempotent schema creation and versioned migrations for `opensecond-connector-postgres`.

use opensecond_connector_core::{StoreError, Timestamp};
use sqlx::PgPool;

use crate::config::PostgresConfig;

pub(crate) async fn apply_migrations(
    pool: &PgPool,
    config: &PostgresConfig,
) -> Result<String, StoreError> {
    let schema = config.validated_schema()?.to_owned();

    if config.create_schema_if_missing && schema != "public" {
        let create_schema_sql = format!("CREATE SCHEMA IF NOT EXISTS {schema}");
        sqlx::query(&create_schema_sql)
            .execute(pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
    }

    let create_mig_table = format!(
        "CREATE TABLE IF NOT EXISTS {schema}.connector_schema_migrations (
            version BIGINT PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at BIGINT NOT NULL
        )"
    );
    sqlx::query(&create_mig_table)
        .execute(pool)
        .await
        .map_err(|err| StoreError::Backend(err.to_string()))?;

    let version_query =
        format!("SELECT COALESCE(MAX(version), 0) FROM {schema}.connector_schema_migrations");
    let current_version: i64 = sqlx::query_scalar(&version_query)
        .fetch_one(pool)
        .await
        .map_err(|err| StoreError::Backend(err.to_string()))?;

    let migrations = migration_definitions(&schema);
    for (version, name, statements) in migrations {
        if version <= current_version {
            continue;
        }
        let mut tx = pool
            .begin()
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;

        for stmt in statements {
            sqlx::query(&stmt)
                .execute(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
        }

        let insert_mig = format!(
            "INSERT INTO {schema}.connector_schema_migrations (version, name, applied_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (version) DO NOTHING"
        );
        sqlx::query(&insert_mig)
            .bind(version)
            .bind(name)
            .bind(Timestamp::now().unix_secs())
            .execute(&mut *tx)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;

        tx.commit()
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
    }

    Ok(schema)
}

fn migration_definitions(schema: &str) -> Vec<(i64, &'static str, Vec<String>)> {
    let mut v1_statements = core_tables(schema);
    v1_statements.extend(lifecycle_and_oauth_tables(schema));
    vec![
        (1, "initial_connector_postgres_schema", v1_statements),
        (
            2,
            "connection_lifecycle_and_scope",
            connection_lifecycle_columns(schema),
        ),
    ]
}

fn connection_lifecycle_columns(schema: &str) -> Vec<String> {
    [
        "label TEXT",
        "paused_at_utc BIGINT",
        "paused_by TEXT",
        "snoozed_until_utc BIGINT",
        "scope_json TEXT",
    ]
    .iter()
    .map(|column| {
        format!("ALTER TABLE {schema}.connector_connections ADD COLUMN IF NOT EXISTS {column}")
    })
    .collect()
}

fn core_tables(schema: &str) -> Vec<String> {
    vec![
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_cursors (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                token TEXT NOT NULL,
                updated_at_utc BIGINT NOT NULL,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_dedupe (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                source TEXT NOT NULL,
                account TEXT NOT NULL,
                external_id TEXT NOT NULL,
                seen_at_utc BIGINT NOT NULL,
                PRIMARY KEY (scope, connection_id, source, account, external_id)
            )"
        ),
        format!(
            "CREATE INDEX IF NOT EXISTS idx_connector_dedupe_scope_seen
             ON {schema}.connector_dedupe (scope, connection_id, seen_at_utc)"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_leases (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                owner_id TEXT,
                fencing_token BIGINT NOT NULL DEFAULT 0,
                expires_at_utc BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_health (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('ok', 'warn', 'down', 'off')),
                last_error TEXT,
                last_synced_at_utc BIGINT,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                next_retry_at_utc BIGINT,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_events (
                seq BIGSERIAL PRIMARY KEY,
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                source TEXT NOT NULL,
                account TEXT NOT NULL,
                external_id TEXT NOT NULL,
                thread_key TEXT,
                sender_key TEXT,
                occurred_at_utc BIGINT NOT NULL,
                received_at_utc BIGINT NOT NULL,
                kind_json TEXT NOT NULL,
                headers_json TEXT NOT NULL,
                body TEXT NOT NULL,
                attachments_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                UNIQUE (scope, connection_id, source, account, external_id)
            )"
        ),
        format!(
            "CREATE INDEX IF NOT EXISTS idx_connector_events_tenant_seq
             ON {schema}.connector_events (scope, connection_id, seq)"
        ),
        format!(
            "CREATE INDEX IF NOT EXISTS idx_connector_events_scope_thread
             ON {schema}.connector_events (scope, thread_key)"
        ),
    ]
}

fn lifecycle_and_oauth_tables(schema: &str) -> Vec<String> {
    vec![
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_watches (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                watch_id TEXT NOT NULL,
                resource_id TEXT,
                expires_at_utc BIGINT NOT NULL,
                renewed_at_utc BIGINT NOT NULL,
                metadata_json TEXT NOT NULL,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE INDEX IF NOT EXISTS idx_connector_watches_expires
             ON {schema}.connector_watches (expires_at_utc)"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_action_receipts (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                external_id TEXT,
                completed_at_utc BIGINT NOT NULL,
                metadata_json TEXT NOT NULL,
                PRIMARY KEY (scope, connection_id, idempotency_key)
            )"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_connections (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                owner_id TEXT,
                account_label TEXT,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                updated_at_utc BIGINT NOT NULL,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE INDEX IF NOT EXISTS idx_connector_connections_scope_owner
             ON {schema}.connector_connections (scope, owner_id)"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_oauth_tokens (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                access_envelope_json TEXT NOT NULL,
                refresh_envelope_json TEXT,
                scopes_json TEXT NOT NULL,
                expires_at_utc BIGINT NOT NULL,
                reauth_required BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at_utc BIGINT NOT NULL,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {schema}.connector_oauth_locks (
                scope TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                owner_id TEXT,
                fencing_token BIGINT NOT NULL DEFAULT 0,
                expires_at_utc BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (scope, connection_id)
            )"
        ),
    ]
}
