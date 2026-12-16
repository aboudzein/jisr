//! Multi-pod `PostgreSQL` implementation of [`StateStore`], [`EventSink`], and [`OAuthTokenStore`].

use std::collections::BTreeMap;

use opensecond_connector_core::{
    ActionReceipt, AttachmentRef, BoxFuture, ConnectionHealth, ConnectionMeta, Cursor, EventSink,
    ExternalIdentity, HealthStatus, Lease, ScopeId, SignalEvent, SignalKind, SinkError, StateStore,
    StoreError, TenantKey, Timestamp, WatchState,
};
use opensecond_connector_oauth::{
    OAuthError, OAuthTokenStore, RefreshLock, SealedEnvelope, StoredOAuthRecord,
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::config::PostgresConfig;
use crate::schema::apply_migrations;

/// Multi-pod `PostgreSQL` adapter implementing [`StateStore`], [`EventSink`], and
/// [`OAuthTokenStore`] with schema isolation and `FOR UPDATE SKIP LOCKED` fencing.
#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
    schema: String,
}

impl PostgresStore {
    /// Connects to `database_url`, runs pending schema migrations, and returns a [`PostgresStore`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if the schema identifier is invalid, the pool fails
    /// to connect, or schema migrations fail.
    pub async fn connect(database_url: &str, config: PostgresConfig) -> Result<Self, StoreError> {
        let _ = config.validated_schema()?;
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections.max(1))
            .connect(database_url)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        Self::from_pool(pool, config).await
    }

    /// Wraps an existing [`PgPool`] and applies pending schema migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if `config.schema` is invalid or migrations fail.
    pub async fn from_pool(pool: PgPool, config: PostgresConfig) -> Result<Self, StoreError> {
        let schema = apply_migrations(&pool, &config).await?;
        Ok(Self { pool, schema })
    }

    /// Returns a reference to the underlying [`PgPool`].
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Returns the validated `PostgreSQL` schema name isolating this store's tables.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Returns the highest applied migration version recorded in `connector_schema_migrations`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if querying the migrations table fails.
    pub async fn schema_version(&self) -> Result<i64, StoreError> {
        let sql = format!(
            "SELECT COALESCE(MAX(version), 0) FROM {}.connector_schema_migrations",
            self.schema
        );
        sqlx::query_scalar(&sql)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))
    }

    /// Lists all persisted events for `tenant` in durable insertion (`seq`) order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `tenant` is invalid, querying fails, or `JSON` decoding fails.
    pub async fn list_events(&self, tenant: &TenantKey) -> Result<Vec<SignalEvent>, StoreError> {
        tenant.validate()?;
        let sql = format!(
            "SELECT scope, connection_id, source, account, external_id, thread_key,
                    sender_key, occurred_at_utc, received_at_utc, kind_json,
                    headers_json, body, attachments_json, metadata_json
             FROM {}.connector_events
             WHERE scope = $1 AND connection_id = $2
             ORDER BY seq ASC",
            self.schema
        );
        let rows = sqlx::query(&sql)
            .bind(tenant.scope.as_str())
            .bind(&tenant.connection_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        rows.iter().map(decode_event_row).collect()
    }

    /// Lists all persisted events across every connection inside `scope` in `seq` order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or `JSON` decoding fails.
    pub async fn list_events_in_scope(
        &self,
        scope: &ScopeId,
    ) -> Result<Vec<SignalEvent>, StoreError> {
        let sql = format!(
            "SELECT scope, connection_id, source, account, external_id, thread_key,
                    sender_key, occurred_at_utc, received_at_utc, kind_json,
                    headers_json, body, attachments_json, metadata_json
             FROM {}.connector_events
             WHERE scope = $1
             ORDER BY seq ASC",
            self.schema
        );
        let rows = sqlx::query(&sql)
            .bind(scope.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        rows.iter().map(decode_event_row).collect()
    }

    /// Returns the number of persisted events stored for `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `tenant` is invalid or querying fails.
    pub async fn count_events(&self, tenant: &TenantKey) -> Result<usize, StoreError> {
        tenant.validate()?;
        let sql = format!(
            "SELECT COUNT(*) FROM {}.connector_events WHERE scope = $1 AND connection_id = $2",
            self.schema
        );
        let count: i64 = sqlx::query_scalar(&sql)
            .bind(tenant.scope.as_str())
            .bind(&tenant.connection_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        usize::try_from(count)
            .map_err(|err| StoreError::Backend(format!("invalid event count: {err}")))
    }

    fn qualified(&self, table: &str) -> String {
        format!("{}.{table}", self.schema)
    }

    async fn upsert_connection_row(
        &self,
        conn: &mut sqlx::PgConnection,
        meta: &ConnectionMeta,
    ) -> Result<(), StoreError> {
        let scope_json = meta
            .scope
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .json_err()?;
        let sql = format!(
            "INSERT INTO {} (
                scope, connection_id, connector_id, owner_id,
                account_label, enabled, updated_at_utc, label,
                paused_at_utc, paused_by, snoozed_until_utc, scope_json
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (scope, connection_id) DO UPDATE SET
                connector_id = EXCLUDED.connector_id,
                owner_id = EXCLUDED.owner_id,
                account_label = EXCLUDED.account_label,
                enabled = EXCLUDED.enabled,
                updated_at_utc = EXCLUDED.updated_at_utc,
                label = EXCLUDED.label,
                paused_at_utc = EXCLUDED.paused_at_utc,
                paused_by = EXCLUDED.paused_by,
                snoozed_until_utc = EXCLUDED.snoozed_until_utc,
                scope_json = EXCLUDED.scope_json",
            self.qualified("connector_connections")
        );
        sqlx::query(&sql)
            .bind(meta.tenant.scope.as_str())
            .bind(&meta.tenant.connection_id)
            .bind(&meta.connector_id)
            .bind(&meta.owner_id)
            .bind(&meta.account_label)
            .bind(meta.enabled)
            .bind(meta.updated_at_utc.unix_secs())
            .bind(&meta.label)
            .bind(meta.paused_at_utc.map(Timestamp::unix_secs))
            .bind(&meta.paused_by)
            .bind(meta.snoozed_until_utc.map(Timestamp::unix_secs))
            .bind(scope_json)
            .execute(conn)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        Ok(())
    }

    async fn acquire_fenced_row(
        &self,
        table: &str,
        tenant: &TenantKey,
        owner_id: &str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> Result<Option<(u64, Timestamp)>, StoreError> {
        tenant.validate()?;
        let full_table = self.qualified(table);
        let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
        let expires_at = now_utc.plus_secs(ttl);

        let mut tx: Transaction<'_, Postgres> = self
            .pool
            .begin()
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;

        let select_skip_locked = format!(
            "SELECT owner_id, fencing_token, expires_at_utc
             FROM {full_table}
             WHERE scope = $1 AND connection_id = $2
             FOR UPDATE SKIP LOCKED"
        );

        let mut locked_row = sqlx::query(&select_skip_locked)
            .bind(tenant.scope.as_str())
            .bind(&tenant.connection_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;

        if locked_row.is_none() {
            // Distinguish "row is currently locked by another pod" from "row never existed yet".
            let exists_sql = format!(
                "SELECT EXISTS(SELECT 1 FROM {full_table} WHERE scope = $1 AND connection_id = $2)"
            );
            let row_exists: bool = sqlx::query_scalar(&exists_sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            if row_exists {
                tx.commit()
                    .await
                    .map_err(|err| StoreError::Backend(err.to_string()))?;
                return Ok(None);
            }

            let bootstrap_sql = format!(
                "INSERT INTO {full_table} (scope, connection_id, owner_id, fencing_token, expires_at_utc)
                 VALUES ($1, $2, NULL, 0, 0)
                 ON CONFLICT (scope, connection_id) DO NOTHING"
            );
            sqlx::query(&bootstrap_sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .execute(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;

            locked_row = sqlx::query(&select_skip_locked)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
        }

        let Some(row) = locked_row else {
            tx.commit()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            return Ok(None);
        };

        let current_owner: Option<String> = row.get(0);
        let prev_token_raw: i64 = row.get(1);
        let existing_expires: i64 = row.get(2);

        if current_owner.is_some() && existing_expires > now_utc.unix_secs() {
            tx.commit()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            return Ok(None);
        }

        let prev_token = u64::try_from(prev_token_raw.max(0)).unwrap_or(0);
        let next_token = prev_token.saturating_add(1);
        let next_token_i64 = i64::try_from(next_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;

        let update_sql = format!(
            "UPDATE {full_table}
             SET owner_id = $3, fencing_token = $4, expires_at_utc = $5
             WHERE scope = $1 AND connection_id = $2"
        );
        sqlx::query(&update_sql)
            .bind(tenant.scope.as_str())
            .bind(&tenant.connection_id)
            .bind(owner_id)
            .bind(next_token_i64)
            .bind(expires_at.unix_secs())
            .execute(&mut *tx)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;

        tx.commit()
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        Ok(Some((next_token, expires_at)))
    }

    async fn release_fenced_row(
        &self,
        table: &str,
        tenant: &TenantKey,
        owner_id: &str,
        fencing_token: u64,
    ) -> Result<(), StoreError> {
        tenant.validate()?;
        let token = i64::try_from(fencing_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;
        let full_table = self.qualified(table);
        let sql = format!(
            "UPDATE {full_table}
             SET owner_id = NULL, expires_at_utc = 0
             WHERE scope = $1 AND connection_id = $2
               AND owner_id = $3 AND fencing_token = $4"
        );
        sqlx::query(&sql)
            .bind(tenant.scope.as_str())
            .bind(&tenant.connection_id)
            .bind(owner_id)
            .bind(token)
            .execute(&self.pool)
            .await
            .map_err(|err| StoreError::Backend(err.to_string()))?;
        Ok(())
    }
}

impl StateStore for PostgresStore {
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "SELECT token, updated_at_utc FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_cursors")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(row.map(|r| {
                let token: String = r.get(0);
                let updated: i64 = r.get(1);
                Cursor::new(token, Timestamp::from_unix_secs(updated))
            }))
        })
    }

    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "INSERT INTO {} (scope, connection_id, token, updated_at_utc)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (scope, connection_id) DO UPDATE SET
                     token = EXCLUDED.token,
                     updated_at_utc = EXCLUDED.updated_at_utc",
                self.qualified("connector_cursors")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(&cursor.token)
                .bind(cursor.updated_at_utc.unix_secs())
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let expected_token = i64::try_from(lease.fencing_token)
                .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;

            let check_sql = format!(
                "SELECT 1 FROM {}
                 WHERE scope = $1 AND connection_id = $2
                   AND owner_id = $3 AND fencing_token = $4
                   AND expires_at_utc != 0
                 FOR UPDATE",
                self.qualified("connector_leases")
            );
            let held: Option<i32> = sqlx::query_scalar(&check_sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(&lease.owner_id)
                .bind(expected_token)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;

            if held.is_none() {
                return Err(StoreError::LeaseLost {
                    tenant: tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            }

            let upsert_sql = format!(
                "INSERT INTO {} (scope, connection_id, token, updated_at_utc)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (scope, connection_id) DO UPDATE SET
                     token = EXCLUDED.token,
                     updated_at_utc = EXCLUDED.updated_at_utc",
                self.qualified("connector_cursors")
            );
            sqlx::query(&upsert_sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(&cursor.token)
                .bind(cursor.updated_at_utc.unix_secs())
                .execute(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;

            tx.commit()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            identity.validate()?;
            let sql = format!(
                "SELECT 1 FROM {}
                 WHERE scope = $1 AND connection_id = $2
                   AND source = $3 AND account = $4 AND external_id = $5",
                self.qualified("connector_dedupe")
            );
            let found: Option<i32> = sqlx::query_scalar(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(&identity.source)
                .bind(&identity.account)
                .bind(&identity.external_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(found.is_some())
        })
    }

    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            for identity in identities {
                identity.validate()?;
            }
            if identities.is_empty() {
                return Ok(());
            }
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let sql = format!(
                "INSERT INTO {} (scope, connection_id, source, account, external_id, seen_at_utc)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (scope, connection_id, source, account, external_id) DO NOTHING",
                self.qualified("connector_dedupe")
            );
            for identity in identities {
                sqlx::query(&sql)
                    .bind(tenant.scope.as_str())
                    .bind(&tenant.connection_id)
                    .bind(&identity.source)
                    .bind(&identity.account)
                    .bind(&identity.external_id)
                    .bind(seen_at_utc.unix_secs())
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| StoreError::Backend(err.to_string()))?;
            }
            tx.commit()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>> {
        Box::pin(async move {
            let Some((fencing_token, expires_at_utc)) = self
                .acquire_fenced_row("connector_leases", tenant, owner_id, now_utc, ttl_secs)
                .await?
            else {
                return Ok(None);
            };
            Ok(Some(Lease {
                tenant: tenant.clone(),
                owner_id: owner_id.to_owned(),
                fencing_token,
                expires_at_utc,
            }))
        })
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>> {
        Box::pin(async move {
            lease.tenant.validate()?;
            let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
            let new_expires = now_utc.plus_secs(ttl);
            let expected_token = i64::try_from(lease.fencing_token)
                .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;
            let sql = format!(
                "UPDATE {}
                 SET expires_at_utc = $1
                 WHERE scope = $2 AND connection_id = $3
                   AND owner_id = $4 AND fencing_token = $5
                   AND expires_at_utc > $6",
                self.qualified("connector_leases")
            );
            let res = sqlx::query(&sql)
                .bind(new_expires.unix_secs())
                .bind(lease.tenant.scope.as_str())
                .bind(&lease.tenant.connection_id)
                .bind(&lease.owner_id)
                .bind(expected_token)
                .bind(now_utc.unix_secs())
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            if res.rows_affected() == 0 {
                return Err(StoreError::LeaseLost {
                    tenant: lease.tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            }
            Ok(Lease {
                tenant: lease.tenant.clone(),
                owner_id: lease.owner_id.clone(),
                fencing_token: lease.fencing_token,
                expires_at_utc: new_expires,
            })
        })
    }

    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.release_fenced_row(
                "connector_leases",
                &lease.tenant,
                &lease.owner_id,
                lease.fencing_token,
            )
            .await
        })
    }

    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "SELECT status, last_error, last_synced_at_utc, consecutive_failures, next_retry_at_utc
                 FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_health")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(row.map(|r| decode_health_row(&r)))
        })
    }

    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let failures = i32::try_from(health.consecutive_failures).unwrap_or(i32::MAX);
            let sql = format!(
                "INSERT INTO {} (
                    scope, connection_id, status, last_error, last_synced_at_utc,
                    consecutive_failures, next_retry_at_utc
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (scope, connection_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    last_error = EXCLUDED.last_error,
                    last_synced_at_utc = EXCLUDED.last_synced_at_utc,
                    consecutive_failures = EXCLUDED.consecutive_failures,
                    next_retry_at_utc = EXCLUDED.next_retry_at_utc",
                self.qualified("connector_health")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(health_status_to_str(health.status))
                .bind(&health.last_error)
                .bind(health.last_synced_at_utc.map(Timestamp::unix_secs))
                .bind(failures)
                .bind(health.next_retry_at_utc.map(Timestamp::unix_secs))
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn get_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<WatchState>, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "SELECT watch_id, resource_id, expires_at_utc, renewed_at_utc, metadata_json
                 FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_watches")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            row.map(|r| {
                let metadata_json: String = r.get(4);
                let metadata: BTreeMap<String, Value> =
                    serde_json::from_str(&metadata_json).json_err()?;
                Ok(WatchState {
                    watch_id: r.get(0),
                    resource_id: r.get(1),
                    expires_at_utc: Timestamp::from_unix_secs(r.get::<i64, _>(2)),
                    renewed_at_utc: Timestamp::from_unix_secs(r.get::<i64, _>(3)),
                    metadata,
                })
            })
            .transpose()
        })
    }

    fn put_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        watch: &'a WatchState,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            watch.validate()?;
            let metadata_json = serde_json::to_string(&watch.metadata).json_err()?;
            let sql = format!(
                "INSERT INTO {} (
                    scope, connection_id, watch_id, resource_id, expires_at_utc,
                    renewed_at_utc, metadata_json
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (scope, connection_id) DO UPDATE SET
                    watch_id = EXCLUDED.watch_id,
                    resource_id = EXCLUDED.resource_id,
                    expires_at_utc = EXCLUDED.expires_at_utc,
                    renewed_at_utc = EXCLUDED.renewed_at_utc,
                    metadata_json = EXCLUDED.metadata_json",
                self.qualified("connector_watches")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(&watch.watch_id)
                .bind(&watch.resource_id)
                .bind(watch.expires_at_utc.unix_secs())
                .bind(watch.renewed_at_utc.unix_secs())
                .bind(metadata_json)
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn delete_watch<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "DELETE FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_watches")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn get_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ActionReceipt>, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "SELECT external_id, completed_at_utc, metadata_json
                 FROM {}
                 WHERE scope = $1 AND connection_id = $2 AND idempotency_key = $3",
                self.qualified("connector_action_receipts")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(idempotency_key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            row.map(|r| {
                let metadata_json: String = r.get(2);
                let metadata: BTreeMap<String, Value> =
                    serde_json::from_str(&metadata_json).json_err()?;
                Ok(ActionReceipt {
                    external_id: r.get(0),
                    completed_at_utc: Timestamp::from_unix_secs(r.get::<i64, _>(1)),
                    metadata,
                })
            })
            .transpose()
        })
    }

    fn put_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
        receipt: &'a ActionReceipt,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let metadata_json = serde_json::to_string(&receipt.metadata).json_err()?;
            let sql = format!(
                "INSERT INTO {} (
                    scope, connection_id, idempotency_key, external_id,
                    completed_at_utc, metadata_json
                 ) VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (scope, connection_id, idempotency_key) DO NOTHING",
                self.qualified("connector_action_receipts")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(idempotency_key)
                .bind(&receipt.external_id)
                .bind(receipt.completed_at_utc.unix_secs())
                .bind(metadata_json)
                .execute(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
    }

    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            meta.validate()?;
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            self.upsert_connection_row(&mut conn, meta).await
        })
    }

    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let sql = format!(
                "SELECT {CONNECTION_COLUMNS} FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_connections")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            row.map(|r| decode_connection_row(&r)).transpose()
        })
    }

    fn list_connections<'a>(
        &'a self,
        scope: &'a ScopeId,
    ) -> BoxFuture<'a, Result<Vec<ConnectionMeta>, StoreError>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {CONNECTION_COLUMNS} FROM {} WHERE scope = $1 ORDER BY connection_id ASC",
                self.qualified("connector_connections")
            );
            let rows = sqlx::query(&sql)
                .bind(scope.as_str())
                .fetch_all(&self.pool)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            rows.iter().map(decode_connection_row).collect()
        })
    }

    fn update_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
        update: &'a (dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            tenant.validate()?;
            let mut tx: Transaction<'_, Postgres> = self
                .pool
                .begin()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let sql = format!(
                "SELECT {CONNECTION_COLUMNS} FROM {} WHERE scope = $1 AND connection_id = $2
                 FOR UPDATE",
                self.qualified("connector_connections")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let Some(row) = row else {
                return Err(StoreError::ConnectionNotFound(tenant.clone()));
            };
            let mut meta = decode_connection_row(&row)?;
            update(&mut meta);
            meta.validate()?;
            self.upsert_connection_row(&mut tx, &meta).await?;
            tx.commit()
                .await
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(meta)
        })
    }
}

impl EventSink for PostgresStore {
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            for event in events {
                event
                    .validate()
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
            }
            if events.is_empty() {
                return Ok(());
            }

            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|err| SinkError::Backend(err.to_string()))?;

            let sql = format!(
                "INSERT INTO {} (
                    scope, connection_id, source, account, external_id, thread_key,
                    sender_key, occurred_at_utc, received_at_utc, kind_json,
                    headers_json, body, attachments_json, metadata_json
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                 ON CONFLICT (scope, connection_id, source, account, external_id) DO NOTHING",
                self.qualified("connector_events")
            );

            for ev in events {
                let kind_json = serde_json::to_string(&ev.kind)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let headers_json = serde_json::to_string(&ev.headers)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let attachments_json = serde_json::to_string(&ev.attachments)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let metadata_json = serde_json::to_string(&ev.metadata)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;

                sqlx::query(&sql)
                    .bind(ev.tenant.scope.as_str())
                    .bind(&ev.tenant.connection_id)
                    .bind(&ev.source)
                    .bind(&ev.account)
                    .bind(&ev.external_id)
                    .bind(&ev.thread_key)
                    .bind(&ev.sender_key)
                    .bind(ev.occurred_at_utc.unix_secs())
                    .bind(ev.received_at_utc.unix_secs())
                    .bind(kind_json)
                    .bind(headers_json)
                    .bind(&ev.body)
                    .bind(attachments_json)
                    .bind(metadata_json)
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| SinkError::Backend(err.to_string()))?;
            }

            tx.commit()
                .await
                .map_err(|err| SinkError::Backend(err.to_string()))?;
            Ok(())
        })
    }
}

impl OAuthTokenStore for PostgresStore {
    fn get_record<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<StoredOAuthRecord>, OAuthError>> {
        Box::pin(async move {
            tenant
                .validate()
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            let sql = format!(
                "SELECT provider_id, access_envelope_json, refresh_envelope_json,
                        scopes_json, expires_at_utc, reauth_required, updated_at_utc
                 FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_oauth_tokens")
            );
            let row = sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            row.map(|r| {
                let provider_id: String = r.get(0);
                let access_json: String = r.get(1);
                let refresh_json: Option<String> = r.get(2);
                let scopes_json: String = r.get(3);
                let expires_at: i64 = r.get(4);
                let reauth_required: bool = r.get(5);
                let updated_at: i64 = r.get(6);

                let access_token: SealedEnvelope = serde_json::from_str(&access_json)
                    .map_err(|err| OAuthError::Cipher(err.to_string()))?;
                let refresh_token: Option<SealedEnvelope> = refresh_json
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|err| OAuthError::Cipher(err.to_string()))?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_json)
                    .map_err(|err| OAuthError::Store(err.to_string()))?;

                Ok(StoredOAuthRecord {
                    tenant: tenant.clone(),
                    provider_id,
                    access_token,
                    refresh_token,
                    scopes,
                    expires_at_utc: Timestamp::from_unix_secs(expires_at),
                    reauth_required,
                    updated_at_utc: Timestamp::from_unix_secs(updated_at),
                })
            })
            .transpose()
        })
    }

    fn put_record<'a>(
        &'a self,
        record: &'a StoredOAuthRecord,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        Box::pin(async move {
            record
                .tenant
                .validate()
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            let access_json = serde_json::to_string(&record.access_token)
                .map_err(|err| OAuthError::Cipher(err.to_string()))?;
            let refresh_json = record
                .refresh_token
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|err| OAuthError::Cipher(err.to_string()))?;
            let scopes_json = serde_json::to_string(&record.scopes)
                .map_err(|err| OAuthError::Store(err.to_string()))?;

            let sql = format!(
                "INSERT INTO {} (
                    scope, connection_id, provider_id, access_envelope_json,
                    refresh_envelope_json, scopes_json, expires_at_utc,
                    reauth_required, updated_at_utc
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (scope, connection_id) DO UPDATE SET
                    provider_id = EXCLUDED.provider_id,
                    access_envelope_json = EXCLUDED.access_envelope_json,
                    refresh_envelope_json = EXCLUDED.refresh_envelope_json,
                    scopes_json = EXCLUDED.scopes_json,
                    expires_at_utc = EXCLUDED.expires_at_utc,
                    reauth_required = EXCLUDED.reauth_required,
                    updated_at_utc = EXCLUDED.updated_at_utc",
                self.qualified("connector_oauth_tokens")
            );
            sqlx::query(&sql)
                .bind(record.tenant.scope.as_str())
                .bind(&record.tenant.connection_id)
                .bind(&record.provider_id)
                .bind(access_json)
                .bind(refresh_json)
                .bind(scopes_json)
                .bind(record.expires_at_utc.unix_secs())
                .bind(record.reauth_required)
                .bind(record.updated_at_utc.unix_secs())
                .execute(&self.pool)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            Ok(())
        })
    }

    fn delete_record<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), OAuthError>> {
        Box::pin(async move {
            tenant
                .validate()
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            let sql = format!(
                "DELETE FROM {} WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_oauth_tokens")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .execute(&self.pool)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            Ok(())
        })
    }

    fn mark_reauth_required<'a>(
        &'a self,
        tenant: &'a TenantKey,
        reauth_required: bool,
        updated_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        Box::pin(async move {
            tenant
                .validate()
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            let sql = format!(
                "UPDATE {} SET reauth_required = $3, updated_at_utc = $4
                 WHERE scope = $1 AND connection_id = $2",
                self.qualified("connector_oauth_tokens")
            );
            sqlx::query(&sql)
                .bind(tenant.scope.as_str())
                .bind(&tenant.connection_id)
                .bind(reauth_required)
                .bind(updated_at_utc.unix_secs())
                .execute(&self.pool)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
            Ok(())
        })
    }

    fn acquire_refresh_lock<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<RefreshLock>, OAuthError>> {
        Box::pin(async move {
            let Some((fencing_token, expires_at_utc)) = self
                .acquire_fenced_row("connector_oauth_locks", tenant, owner_id, now_utc, ttl_secs)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?
            else {
                return Ok(None);
            };
            Ok(Some(RefreshLock {
                tenant: tenant.clone(),
                owner_id: owner_id.to_owned(),
                fencing_token,
                expires_at_utc,
            }))
        })
    }

    fn release_refresh_lock<'a>(
        &'a self,
        lock: &'a RefreshLock,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        Box::pin(async move {
            self.release_fenced_row(
                "connector_oauth_locks",
                &lock.tenant,
                &lock.owner_id,
                lock.fencing_token,
            )
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))
        })
    }
}

fn decode_event_row(row: &sqlx::postgres::PgRow) -> Result<SignalEvent, StoreError> {
    let scope: String = row.get(0);
    let connection_id: String = row.get(1);
    let source: String = row.get(2);
    let account: String = row.get(3);
    let external_id: String = row.get(4);
    let thread_key: Option<String> = row.get(5);
    let sender_key: Option<String> = row.get(6);
    let occurred_at: i64 = row.get(7);
    let received_at: i64 = row.get(8);
    let kind_json: String = row.get(9);
    let headers_json: String = row.get(10);
    let body: String = row.get(11);
    let attachments_json: String = row.get(12);
    let metadata_json: String = row.get(13);

    let kind: SignalKind = serde_json::from_str(&kind_json).json_err()?;
    let headers: BTreeMap<String, String> = serde_json::from_str(&headers_json).json_err()?;
    let attachments: Vec<AttachmentRef> = serde_json::from_str(&attachments_json).json_err()?;
    let metadata: BTreeMap<String, Value> = serde_json::from_str(&metadata_json).json_err()?;

    Ok(SignalEvent {
        tenant: TenantKey::new(scope, connection_id),
        source,
        account,
        external_id,
        thread_key,
        sender_key,
        occurred_at_utc: Timestamp::from_unix_secs(occurred_at),
        received_at_utc: Timestamp::from_unix_secs(received_at),
        kind,
        headers,
        body,
        attachments,
        metadata,
    })
}

fn decode_health_row(row: &sqlx::postgres::PgRow) -> ConnectionHealth {
    let status_raw: String = row.get(0);
    let last_error: Option<String> = row.get(1);
    let last_synced: Option<i64> = row.get(2);
    let failures: i32 = row.get(3);
    let next_retry: Option<i64> = row.get(4);

    let status = match status_raw.as_str() {
        "warn" => HealthStatus::Warn,
        "down" => HealthStatus::Down,
        "off" => HealthStatus::Off,
        _ => HealthStatus::Ok,
    };

    ConnectionHealth {
        status,
        last_error,
        last_synced_at_utc: last_synced.map(Timestamp::from_unix_secs),
        consecutive_failures: u32::try_from(failures.max(0)).unwrap_or(u32::MAX),
        next_retry_at_utc: next_retry.map(Timestamp::from_unix_secs),
    }
}

const CONNECTION_COLUMNS: &str = "scope, connection_id, connector_id, owner_id, \
    account_label, enabled, updated_at_utc, label, \
    paused_at_utc, paused_by, snoozed_until_utc, scope_json";

fn decode_connection_row(row: &sqlx::postgres::PgRow) -> Result<ConnectionMeta, StoreError> {
    let scope: String = row.get(0);
    let connection_id: String = row.get(1);
    let scope_json: Option<String> = row.get(11);
    let resource_scope = scope_json
        .map(|raw| serde_json::from_str::<Value>(&raw))
        .transpose()
        .json_err()?;
    Ok(ConnectionMeta {
        tenant: TenantKey::new(scope, connection_id),
        connector_id: row.get(2),
        owner_id: row.get(3),
        account_label: row.get(4),
        enabled: row.get(5),
        updated_at_utc: Timestamp::from_unix_secs(row.get(6)),
        label: row.get(7),
        paused_at_utc: row.get::<Option<i64>, _>(8).map(Timestamp::from_unix_secs),
        paused_by: row.get(9),
        snoozed_until_utc: row.get::<Option<i64>, _>(10).map(Timestamp::from_unix_secs),
        scope: resource_scope,
    })
}

const fn health_status_to_str(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::Ok => "ok",
        HealthStatus::Warn => "warn",
        HealthStatus::Down => "down",
        HealthStatus::Off => "off",
    }
}

trait JsonResultExt<T> {
    fn json_err(self) -> Result<T, StoreError>;
}

impl<T> JsonResultExt<T> for Result<T, serde_json::Error> {
    fn json_err(self) -> Result<T, StoreError> {
        self.map_err(|err| StoreError::Serialization(err.to_string()))
    }
}
