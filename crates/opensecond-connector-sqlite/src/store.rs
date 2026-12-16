//! Multi-tenant SQLite implementation of [`StateStore`] and [`EventSink`].

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use opensecond_connector_core::{
    ActionReceipt, AttachmentRef, BoxFuture, ConnectionHealth, ConnectionMeta, Cursor, EventSink,
    ExternalIdentity, HealthStatus, Lease, ScopeId, SignalEvent, SignalKind, SinkError, StateStore,
    StoreError, TenantKey, Timestamp, WatchState,
};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde_json::Value;

use crate::schema::{apply_migrations, configure_connection};

/// Bundled SQLite store implementing both [`StateStore`] and [`EventSink`].
///
/// Connections enable `WAL` journal mode, `foreign_keys = ON`, `busy_timeout = 5000`,
/// and track schema versions explicitly in `schema_migrations`. Lock guards are
/// always acquired and released synchronously before returning boxed futures.
#[derive(Debug)]
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    /// Opens or creates a SQLite database at `path`, creating parent directories
    /// if necessary, configuring WAL pragmas, and running pending migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if creating directories, opening the database,
    /// configuring pragmas, or applying migrations fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                StoreError::Backend(format!(
                    "failed to create directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(path_ref).db_err()?;
        Self::init(conn)
    }

    /// Opens an isolated in-memory SQLite database with the full `opensecond-connector-sqlite` schema.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if initialization or migration fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().db_err()?;
        Self::init(conn)
    }

    /// Returns the highest applied migration version recorded in `schema_migrations`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if querying `schema_migrations` fails.
    pub fn schema_version(&self) -> Result<i64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .db_err()
    }

    /// Returns the active SQLite `journal_mode` pragma in lowercase (for example,
    /// `"wal"` for file-backed stores or `"memory"` for in-memory stores).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if querying the pragma fails.
    pub fn journal_mode(&self) -> Result<String, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .db_err()?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Returns `true` when SQLite `foreign_keys` enforcement is enabled.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if querying the pragma fails.
    pub fn foreign_keys_enabled(&self) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let enabled: i64 = conn
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .db_err()?;
        Ok(enabled != 0)
    }

    /// Lists all persisted events for `tenant` in durable insertion (`seq`) order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if validation, querying, or JSON decoding fails.
    pub fn list_events(&self, tenant: &TenantKey) -> Result<Vec<SignalEvent>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn
            .prepare(
                "SELECT scope, connection_id, source, account, external_id, thread_key,
                        sender_key, occurred_at_utc, received_at_utc, kind_json,
                        headers_json, body, attachments_json, metadata_json
                 FROM connector_events
                 WHERE scope = ?1 AND connection_id = ?2
                 ORDER BY seq ASC",
            )
            .db_err()?;
        let rows = stmt
            .query_map(
                params![tenant.scope.as_str(), tenant.connection_id],
                decode_event_row,
            )
            .db_err()?;
        collect_decoded_rows(rows)
    }

    /// Lists all persisted events across every connection inside `scope` in `seq` order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or JSON decoding fails.
    pub fn list_events_in_scope(&self, scope: &ScopeId) -> Result<Vec<SignalEvent>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn
            .prepare(
                "SELECT scope, connection_id, source, account, external_id, thread_key,
                        sender_key, occurred_at_utc, received_at_utc, kind_json,
                        headers_json, body, attachments_json, metadata_json
                 FROM connector_events
                 WHERE scope = ?1
                 ORDER BY seq ASC",
            )
            .db_err()?;
        let rows = stmt
            .query_map(params![scope.as_str()], decode_event_row)
            .db_err()?;
        collect_decoded_rows(rows)
    }

    /// Returns the number of persisted events stored for `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `tenant` is invalid or querying fails.
    pub fn count_events(&self, tenant: &TenantKey) -> Result<usize, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM connector_events WHERE scope = ?1 AND connection_id = ?2",
                params![tenant.scope.as_str(), tenant.connection_id],
                |row| row.get(0),
            )
            .db_err()?;
        usize::try_from(count)
            .map_err(|err| StoreError::Backend(format!("invalid event count: {err}")))
    }

    fn init(mut conn: Connection) -> Result<Self, StoreError> {
        configure_connection(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn get_cursor_sync(&self, tenant: &TenantKey) -> Result<Option<Cursor>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row(
            "SELECT token, updated_at_utc
             FROM connector_cursors
             WHERE scope = ?1 AND connection_id = ?2",
            params![tenant.scope.as_str(), tenant.connection_id],
            |row| {
                let token: String = row.get(0)?;
                let updated: i64 = row.get(1)?;
                Ok(Cursor::new(token, Timestamp::from_unix_secs(updated)))
            },
        )
        .optional()
        .db_err()
    }

    fn put_cursor_sync(&self, tenant: &TenantKey, cursor: &Cursor) -> Result<(), StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT INTO connector_cursors (scope, connection_id, token, updated_at_utc)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scope, connection_id) DO UPDATE SET
                 token = excluded.token,
                 updated_at_utc = excluded.updated_at_utc",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                cursor.token,
                cursor.updated_at_utc.unix_secs(),
            ],
        )
        .db_err()?;
        Ok(())
    }

    fn is_duplicate_sync(
        &self,
        tenant: &TenantKey,
        identity: &ExternalIdentity,
    ) -> Result<bool, StoreError> {
        tenant.validate()?;
        identity.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM connector_dedupe
                 WHERE scope = ?1 AND connection_id = ?2
                   AND source = ?3 AND account = ?4 AND external_id = ?5",
                params![
                    tenant.scope.as_str(),
                    tenant.connection_id,
                    identity.source,
                    identity.account,
                    identity.external_id,
                ],
                |row| row.get(0),
            )
            .optional()
            .db_err()?;
        Ok(found.is_some())
    }

    fn mark_seen_sync(
        &self,
        tenant: &TenantKey,
        identities: &[ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> Result<(), StoreError> {
        tenant.validate()?;
        for identity in identities {
            identity.validate()?;
        }
        if identities.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .db_err()?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO connector_dedupe (scope, connection_id, source, account, external_id, seen_at_utc)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(scope, connection_id, source, account, external_id) DO NOTHING",
                )
                .db_err()?;
            for identity in identities {
                stmt.execute(params![
                    tenant.scope.as_str(),
                    tenant.connection_id,
                    identity.source,
                    identity.account,
                    identity.external_id,
                    seen_at_utc.unix_secs(),
                ])
                .db_err()?;
            }
        }
        tx.commit().db_err()?;
        Ok(())
    }

    fn acquire_lease_sync(
        &self,
        tenant: &TenantKey,
        owner_id: &str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, StoreError> {
        tenant.validate()?;
        let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
        let expires_at = now_utc.plus_secs(ttl);
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .db_err()?;

        let existing: Option<(Option<String>, i64, i64)> = tx
            .query_row(
                "SELECT owner_id, fencing_token, expires_at_utc
                 FROM connector_leases
                 WHERE scope = ?1 AND connection_id = ?2",
                params![tenant.scope.as_str(), tenant.connection_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .db_err()?;

        let prev_token = match existing {
            Some((Some(_owner), _tok, existing_expires))
                if existing_expires > now_utc.unix_secs() =>
            {
                tx.commit().db_err()?;
                return Ok(None);
            }
            Some((_, prev, _)) => u64::try_from(prev.max(0)).unwrap_or(0),
            None => 0,
        };

        let next_token = prev_token.saturating_add(1);
        let next_token_i64 = i64::try_from(next_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;

        tx.execute(
            "INSERT INTO connector_leases (scope, connection_id, owner_id, fencing_token, expires_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(scope, connection_id) DO UPDATE SET
                 owner_id = excluded.owner_id,
                 fencing_token = excluded.fencing_token,
                 expires_at_utc = excluded.expires_at_utc",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                owner_id,
                next_token_i64,
                expires_at.unix_secs(),
            ],
        )
        .db_err()?;

        tx.commit().db_err()?;
        Ok(Some(Lease {
            tenant: tenant.clone(),
            owner_id: owner_id.to_owned(),
            fencing_token: next_token,
            expires_at_utc: expires_at,
        }))
    }

    fn renew_lease_sync(
        &self,
        lease: &Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> Result<Lease, StoreError> {
        lease.tenant.validate()?;
        let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
        let new_expires = now_utc.plus_secs(ttl);
        let expected_token = i64::try_from(lease.fencing_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;

        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .db_err()?;

        let updated = tx
            .execute(
                "UPDATE connector_leases
                 SET expires_at_utc = ?1
                 WHERE scope = ?2 AND connection_id = ?3
                   AND owner_id = ?4 AND fencing_token = ?5
                   AND expires_at_utc > ?6",
                params![
                    new_expires.unix_secs(),
                    lease.tenant.scope.as_str(),
                    lease.tenant.connection_id,
                    lease.owner_id,
                    expected_token,
                    now_utc.unix_secs(),
                ],
            )
            .db_err()?;

        if updated == 0 {
            return Err(StoreError::LeaseLost {
                tenant: lease.tenant.clone(),
                expected_token: lease.fencing_token,
            });
        }

        tx.commit().db_err()?;
        Ok(Lease {
            tenant: lease.tenant.clone(),
            owner_id: lease.owner_id.clone(),
            fencing_token: lease.fencing_token,
            expires_at_utc: new_expires,
        })
    }

    fn release_lease_sync(&self, lease: &Lease) -> Result<(), StoreError> {
        lease.tenant.validate()?;
        let token = i64::try_from(lease.fencing_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "UPDATE connector_leases
             SET owner_id = NULL, expires_at_utc = 0
             WHERE scope = ?1 AND connection_id = ?2
               AND owner_id = ?3 AND fencing_token = ?4",
            params![
                lease.tenant.scope.as_str(),
                lease.tenant.connection_id,
                lease.owner_id,
                token,
            ],
        )
        .db_err()?;
        Ok(())
    }

    fn get_health_sync(&self, tenant: &TenantKey) -> Result<Option<ConnectionHealth>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row(
            "SELECT status, last_error, last_synced_at_utc, consecutive_failures, next_retry_at_utc
             FROM connector_health
             WHERE scope = ?1 AND connection_id = ?2",
            params![tenant.scope.as_str(), tenant.connection_id],
            decode_health_row,
        )
        .optional()
        .db_err()
    }

    fn put_health_sync(
        &self,
        tenant: &TenantKey,
        health: &ConnectionHealth,
    ) -> Result<(), StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT INTO connector_health (
                scope, connection_id, status, last_error, last_synced_at_utc,
                consecutive_failures, next_retry_at_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(scope, connection_id) DO UPDATE SET
                status = excluded.status,
                last_error = excluded.last_error,
                last_synced_at_utc = excluded.last_synced_at_utc,
                consecutive_failures = excluded.consecutive_failures,
                next_retry_at_utc = excluded.next_retry_at_utc",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                health_status_to_str(health.status),
                health.last_error,
                health.last_synced_at_utc.map(Timestamp::unix_secs),
                i64::from(health.consecutive_failures),
                health.next_retry_at_utc.map(Timestamp::unix_secs),
            ],
        )
        .db_err()?;
        Ok(())
    }

    fn emit_batch_sync(&self, events: &[SignalEvent]) -> Result<(), SinkError> {
        for event in events {
            event
                .validate()
                .map_err(|err| SinkError::Rejected(err.to_string()))?;
        }
        if events.is_empty() {
            return Ok(());
        }

        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| SinkError::Backend(err.to_string()))?;

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO connector_events (
                        scope, connection_id, source, account, external_id, thread_key,
                        sender_key, occurred_at_utc, received_at_utc, kind_json,
                        headers_json, body, attachments_json, metadata_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .map_err(|err| SinkError::Backend(err.to_string()))?;

            for ev in events {
                let kind_json = serde_json::to_string(&ev.kind)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let headers_json = serde_json::to_string(&ev.headers)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let attachments_json = serde_json::to_string(&ev.attachments)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;
                let metadata_json = serde_json::to_string(&ev.metadata)
                    .map_err(|err| SinkError::Rejected(err.to_string()))?;

                stmt.execute(params![
                    ev.tenant.scope.as_str(),
                    ev.tenant.connection_id,
                    ev.source,
                    ev.account,
                    ev.external_id,
                    ev.thread_key,
                    ev.sender_key,
                    ev.occurred_at_utc.unix_secs(),
                    ev.received_at_utc.unix_secs(),
                    kind_json,
                    headers_json,
                    ev.body,
                    attachments_json,
                    metadata_json,
                ])
                .map_err(|err| SinkError::Backend(err.to_string()))?;
            }
        }

        tx.commit()
            .map_err(|err| SinkError::Backend(err.to_string()))?;
        Ok(())
    }

    fn put_cursor_fenced_sync(
        &self,
        tenant: &TenantKey,
        lease: &Lease,
        cursor: &Cursor,
    ) -> Result<(), StoreError> {
        tenant.validate()?;
        let expected_token = i64::try_from(lease.fencing_token)
            .map_err(|err| StoreError::Backend(format!("fencing token overflow: {err}")))?;
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .db_err()?;

        let held: Option<i64> = tx
            .query_row(
                "SELECT 1
                 FROM connector_leases
                 WHERE scope = ?1 AND connection_id = ?2
                   AND owner_id = ?3 AND fencing_token = ?4
                   AND expires_at_utc != 0",
                params![
                    tenant.scope.as_str(),
                    tenant.connection_id,
                    lease.owner_id,
                    expected_token,
                ],
                |row| row.get(0),
            )
            .optional()
            .db_err()?;

        if held.is_none() {
            return Err(StoreError::LeaseLost {
                tenant: tenant.clone(),
                expected_token: lease.fencing_token,
            });
        }

        tx.execute(
            "INSERT INTO connector_cursors (scope, connection_id, token, updated_at_utc)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scope, connection_id) DO UPDATE SET
                 token = excluded.token,
                 updated_at_utc = excluded.updated_at_utc",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                cursor.token,
                cursor.updated_at_utc.unix_secs(),
            ],
        )
        .db_err()?;

        tx.commit().db_err()?;
        Ok(())
    }

    fn get_watch_sync(&self, tenant: &TenantKey) -> Result<Option<WatchState>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let row: Option<(String, Option<String>, i64, i64, String)> = conn
            .query_row(
                "SELECT watch_id, resource_id, expires_at_utc, renewed_at_utc, metadata_json
                 FROM connector_watches
                 WHERE scope = ?1 AND connection_id = ?2",
                params![tenant.scope.as_str(), tenant.connection_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .db_err()?;
        row.map(
            |(watch_id, resource_id, expires_at, renewed_at, metadata_json)| {
                let metadata: BTreeMap<String, Value> =
                    serde_json::from_str(&metadata_json).json_err()?;
                Ok(WatchState {
                    watch_id,
                    resource_id,
                    expires_at_utc: Timestamp::from_unix_secs(expires_at),
                    renewed_at_utc: Timestamp::from_unix_secs(renewed_at),
                    metadata,
                })
            },
        )
        .transpose()
    }

    fn put_watch_sync(&self, tenant: &TenantKey, watch: &WatchState) -> Result<(), StoreError> {
        tenant.validate()?;
        watch.validate()?;
        let metadata_json = serde_json::to_string(&watch.metadata).json_err()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT INTO connector_watches (
                scope, connection_id, watch_id, resource_id, expires_at_utc,
                renewed_at_utc, metadata_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(scope, connection_id) DO UPDATE SET
                watch_id = excluded.watch_id,
                resource_id = excluded.resource_id,
                expires_at_utc = excluded.expires_at_utc,
                renewed_at_utc = excluded.renewed_at_utc,
                metadata_json = excluded.metadata_json",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                watch.watch_id,
                watch.resource_id,
                watch.expires_at_utc.unix_secs(),
                watch.renewed_at_utc.unix_secs(),
                metadata_json,
            ],
        )
        .db_err()?;
        Ok(())
    }

    fn delete_watch_sync(&self, tenant: &TenantKey) -> Result<(), StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "DELETE FROM connector_watches WHERE scope = ?1 AND connection_id = ?2",
            params![tenant.scope.as_str(), tenant.connection_id],
        )
        .db_err()?;
        Ok(())
    }

    fn get_action_receipt_sync(
        &self,
        tenant: &TenantKey,
        idempotency_key: &str,
    ) -> Result<Option<ActionReceipt>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let row: Option<(Option<String>, i64, String)> = conn
            .query_row(
                "SELECT external_id, completed_at_utc, metadata_json
                 FROM connector_action_receipts
                 WHERE scope = ?1 AND connection_id = ?2 AND idempotency_key = ?3",
                params![tenant.scope.as_str(), tenant.connection_id, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .db_err()?;
        row.map(|(external_id, completed_at, metadata_json)| {
            let metadata: BTreeMap<String, Value> =
                serde_json::from_str(&metadata_json).json_err()?;
            Ok(ActionReceipt {
                external_id,
                completed_at_utc: Timestamp::from_unix_secs(completed_at),
                metadata,
            })
        })
        .transpose()
    }

    fn put_action_receipt_sync(
        &self,
        tenant: &TenantKey,
        idempotency_key: &str,
        receipt: &ActionReceipt,
    ) -> Result<(), StoreError> {
        tenant.validate()?;
        let metadata_json = serde_json::to_string(&receipt.metadata).json_err()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT INTO connector_action_receipts (
                scope, connection_id, idempotency_key, external_id,
                completed_at_utc, metadata_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope, connection_id, idempotency_key) DO NOTHING",
            params![
                tenant.scope.as_str(),
                tenant.connection_id,
                idempotency_key,
                receipt.external_id,
                receipt.completed_at_utc.unix_secs(),
                metadata_json,
            ],
        )
        .db_err()?;
        Ok(())
    }

    fn put_connection_meta_sync(&self, meta: &ConnectionMeta) -> Result<(), StoreError> {
        meta.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        upsert_connection_row(&conn, meta)
    }

    fn update_connection_meta_sync(
        &self,
        tenant: &TenantKey,
        update: &(dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> Result<ConnectionMeta, StoreError> {
        tenant.validate()?;
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .db_err()?;
        let current = tx
            .query_row(
                &format!("{SELECT_CONNECTION_SQL} WHERE scope = ?1 AND connection_id = ?2"),
                params![tenant.scope.as_str(), tenant.connection_id],
                decode_connection_row,
            )
            .optional()
            .db_err()?;
        let Some(mut meta) = current else {
            return Err(StoreError::ConnectionNotFound(tenant.clone()));
        };
        update(&mut meta);
        meta.validate()?;
        upsert_connection_row(&tx, &meta)?;
        tx.commit().db_err()?;
        Ok(meta)
    }

    fn get_connection_meta_sync(
        &self,
        tenant: &TenantKey,
    ) -> Result<Option<ConnectionMeta>, StoreError> {
        tenant.validate()?;
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row(
            &format!("{SELECT_CONNECTION_SQL} WHERE scope = ?1 AND connection_id = ?2"),
            params![tenant.scope.as_str(), tenant.connection_id],
            decode_connection_row,
        )
        .optional()
        .db_err()
    }

    fn list_connections_sync(&self, scope: &ScopeId) -> Result<Vec<ConnectionMeta>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn
            .prepare(&format!(
                "{SELECT_CONNECTION_SQL} WHERE scope = ?1 ORDER BY connection_id ASC"
            ))
            .db_err()?;
        let rows = stmt
            .query_map(params![scope.as_str()], decode_connection_row)
            .db_err()?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item.db_err()?);
        }
        Ok(list)
    }
}

impl StateStore for SqliteStore {
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>> {
        Box::pin(std::future::ready(self.get_cursor_sync(tenant)))
    }

    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.put_cursor_sync(tenant, cursor)))
    }

    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(std::future::ready(self.is_duplicate_sync(tenant, identity)))
    }

    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.mark_seen_sync(
            tenant,
            identities,
            seen_at_utc,
        )))
    }

    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>> {
        Box::pin(std::future::ready(
            self.acquire_lease_sync(tenant, owner_id, now_utc, ttl_secs),
        ))
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>> {
        Box::pin(std::future::ready(
            self.renew_lease_sync(lease, now_utc, ttl_secs),
        ))
    }

    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.release_lease_sync(lease)))
    }

    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>> {
        Box::pin(std::future::ready(self.get_health_sync(tenant)))
    }

    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.put_health_sync(tenant, health)))
    }

    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(
            self.put_cursor_fenced_sync(tenant, lease, cursor),
        ))
    }

    fn get_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<WatchState>, StoreError>> {
        Box::pin(std::future::ready(self.get_watch_sync(tenant)))
    }

    fn put_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        watch: &'a WatchState,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.put_watch_sync(tenant, watch)))
    }

    fn delete_watch<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.delete_watch_sync(tenant)))
    }

    fn get_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ActionReceipt>, StoreError>> {
        Box::pin(std::future::ready(
            self.get_action_receipt_sync(tenant, idempotency_key),
        ))
    }

    fn put_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
        receipt: &'a ActionReceipt,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.put_action_receipt_sync(
            tenant,
            idempotency_key,
            receipt,
        )))
    }

    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(self.put_connection_meta_sync(meta)))
    }

    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        Box::pin(std::future::ready(self.get_connection_meta_sync(tenant)))
    }

    fn list_connections<'a>(
        &'a self,
        scope: &'a ScopeId,
    ) -> BoxFuture<'a, Result<Vec<ConnectionMeta>, StoreError>> {
        Box::pin(std::future::ready(self.list_connections_sync(scope)))
    }

    fn update_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
        update: &'a (dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(std::future::ready(
            self.update_connection_meta_sync(tenant, update),
        ))
    }
}

impl EventSink for SqliteStore {
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(std::future::ready(self.emit_batch_sync(events)))
    }
}

fn collect_decoded_rows<I>(rows: I) -> Result<Vec<SignalEvent>, StoreError>
where
    I: IntoIterator<Item = rusqlite::Result<Result<SignalEvent, StoreError>>>,
{
    let mut events = Vec::new();
    for item in rows {
        let parsed = item.db_err()??;
        events.push(parsed);
    }
    Ok(events)
}

fn decode_event_row(row: &Row<'_>) -> rusqlite::Result<Result<SignalEvent, StoreError>> {
    let scope: String = row.get(0)?;
    let connection_id: String = row.get(1)?;
    let source: String = row.get(2)?;
    let account: String = row.get(3)?;
    let external_id: String = row.get(4)?;
    let thread_key: Option<String> = row.get(5)?;
    let sender_key: Option<String> = row.get(6)?;
    let occurred_at: i64 = row.get(7)?;
    let received_at: i64 = row.get(8)?;
    let kind_json: String = row.get(9)?;
    let headers_json: String = row.get(10)?;
    let body: String = row.get(11)?;
    let attachments_json: String = row.get(12)?;
    let metadata_json: String = row.get(13)?;

    let parsed = (|| -> Result<SignalEvent, StoreError> {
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
    })();

    Ok(parsed)
}

const SELECT_CONNECTION_SQL: &str = "SELECT scope, connection_id, connector_id, owner_id,
        account_label, enabled, updated_at_utc, label,
        paused_at_utc, paused_by, snoozed_until_utc, scope_json
     FROM connector_connections";

fn upsert_connection_row(conn: &Connection, meta: &ConnectionMeta) -> Result<(), StoreError> {
    let scope_json = meta
        .scope
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .json_err()?;
    conn.execute(
        "INSERT INTO connector_connections (
            scope, connection_id, connector_id, owner_id,
            account_label, enabled, updated_at_utc, label,
            paused_at_utc, paused_by, snoozed_until_utc, scope_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(scope, connection_id) DO UPDATE SET
            connector_id = excluded.connector_id,
            owner_id = excluded.owner_id,
            account_label = excluded.account_label,
            enabled = excluded.enabled,
            updated_at_utc = excluded.updated_at_utc,
            label = excluded.label,
            paused_at_utc = excluded.paused_at_utc,
            paused_by = excluded.paused_by,
            snoozed_until_utc = excluded.snoozed_until_utc,
            scope_json = excluded.scope_json",
        params![
            meta.tenant.scope.as_str(),
            meta.tenant.connection_id,
            meta.connector_id,
            meta.owner_id,
            meta.account_label,
            i64::from(meta.enabled),
            meta.updated_at_utc.unix_secs(),
            meta.label,
            meta.paused_at_utc.map(Timestamp::unix_secs),
            meta.paused_by,
            meta.snoozed_until_utc.map(Timestamp::unix_secs),
            scope_json,
        ],
    )
    .db_err()?;
    Ok(())
}

fn decode_connection_row(row: &Row<'_>) -> rusqlite::Result<ConnectionMeta> {
    let scope: String = row.get(0)?;
    let connection_id: String = row.get(1)?;
    let connector_id: String = row.get(2)?;
    let owner_id: Option<String> = row.get(3)?;
    let account_label: Option<String> = row.get(4)?;
    let enabled: i64 = row.get(5)?;
    let updated_at: i64 = row.get(6)?;
    let label: Option<String> = row.get(7)?;
    let paused_at: Option<i64> = row.get(8)?;
    let paused_by: Option<String> = row.get(9)?;
    let snoozed_until: Option<i64> = row.get(10)?;
    let scope_json: Option<String> = row.get(11)?;
    let resource_scope = scope_json
        .map(|raw| serde_json::from_str::<Value>(&raw))
        .transpose()
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                11,
                rusqlite::types::Type::Text,
                Box::new(err),
            )
        })?;
    Ok(ConnectionMeta {
        tenant: TenantKey::new(scope, connection_id),
        connector_id,
        owner_id,
        account_label,
        enabled: enabled != 0,
        updated_at_utc: Timestamp::from_unix_secs(updated_at),
        label,
        paused_at_utc: paused_at.map(Timestamp::from_unix_secs),
        paused_by,
        snoozed_until_utc: snoozed_until.map(Timestamp::from_unix_secs),
        scope: resource_scope,
    })
}

fn decode_health_row(row: &Row<'_>) -> rusqlite::Result<ConnectionHealth> {
    let status_raw: String = row.get(0)?;
    let last_error: Option<String> = row.get(1)?;
    let last_synced: Option<i64> = row.get(2)?;
    let failures: i64 = row.get(3)?;
    let next_retry: Option<i64> = row.get(4)?;

    let status = match status_raw.as_str() {
        "warn" => HealthStatus::Warn,
        "down" => HealthStatus::Down,
        "off" => HealthStatus::Off,
        _ => HealthStatus::Ok,
    };

    Ok(ConnectionHealth {
        status,
        last_error,
        last_synced_at_utc: last_synced.map(Timestamp::from_unix_secs),
        consecutive_failures: u32::try_from(failures.max(0)).unwrap_or(u32::MAX),
        next_retry_at_utc: next_retry.map(Timestamp::from_unix_secs),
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

trait DbResultExt<T> {
    fn db_err(self) -> Result<T, StoreError>;
}

impl<T> DbResultExt<T> for Result<T, rusqlite::Error> {
    fn db_err(self) -> Result<T, StoreError> {
        self.map_err(|err| StoreError::Backend(err.to_string()))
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
