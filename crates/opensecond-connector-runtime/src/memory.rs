//! Reference in-memory implementations of [`StateStore`], [`SecretStore`], [`EventSink`], and a deterministic [`MockConnector`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError};

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, BoxFuture, ConnectionHealth, ConnectionMeta,
    ConnectorError, ConnectorManifest, Cursor, EventSink, ExternalIdentity, IngestConnector, Lease,
    ScopeId, SecretError, SecretStore, SignalEvent, SinkError, StateStore, StoreError, SyncBatch,
    TenantKey, Timestamp, WatchConnector, WatchState,
};

#[derive(Debug, Clone)]
struct StoredLease {
    last_fencing_token: u64,
    active: Option<Lease>,
}

#[derive(Debug, Default)]
struct StateInner {
    cursors: BTreeMap<TenantKey, Cursor>,
    seen: BTreeSet<(TenantKey, ExternalIdentity)>,
    leases: BTreeMap<TenantKey, StoredLease>,
    health: BTreeMap<TenantKey, ConnectionHealth>,
    watches: BTreeMap<TenantKey, WatchState>,
    action_receipts: BTreeMap<(TenantKey, String), ActionReceipt>,
    connections: BTreeMap<TenantKey, ConnectionMeta>,
}

/// Thread-safe in-memory [`StateStore`] enforcing full lease fencing and multi-tenant isolation.
///
/// Lock guards are strictly scoped inside synchronous blocks and released before
/// returning `BoxFuture`, so no `std::sync::MutexGuard` is ever held across `.await`.
#[derive(Debug, Default)]
pub struct InMemoryStateStore {
    inner: Mutex<StateInner>,
}

impl InMemoryStateStore {
    /// Creates an empty in-memory state store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of the committed [`Cursor`] for `tenant`, if any.
    pub fn cursor_snapshot(&self, tenant: &TenantKey) -> Option<Cursor> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.cursors.get(tenant).cloned()
    }

    /// Returns the number of deduplication identities recorded for `tenant`.
    pub fn seen_count(&self, tenant: &TenantKey) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.seen.iter().filter(|(t, _)| t == tenant).count()
    }

    /// Returns the currently recorded [`Lease`] for `tenant`, if one is held.
    pub fn active_lease(&self, tenant: &TenantKey) -> Option<Lease> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .leases
            .get(tenant)
            .and_then(|entry| entry.active.clone())
    }

    /// Returns a snapshot of [`ConnectionHealth`] for `tenant`, if recorded.
    pub fn health_snapshot(&self, tenant: &TenantKey) -> Option<ConnectionHealth> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.health.get(tenant).cloned()
    }
}

impl StateStore for InMemoryStateStore {
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.cursors.get(tenant).cloned()
        });
        Box::pin(std::future::ready(res))
    }

    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.cursors.insert(tenant.clone(), cursor.clone());
        });
        Box::pin(std::future::ready(res))
    }

    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let res = (|| {
            tenant.validate()?;
            identity.validate()?;
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            Ok(guard.seen.contains(&(tenant.clone(), identity.clone())))
        })();
        Box::pin(std::future::ready(res))
    }

    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        _seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = (|| {
            tenant.validate()?;
            for identity in identities {
                identity.validate()?;
            }
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            for identity in identities {
                guard.seen.insert((tenant.clone(), identity.clone()));
            }
            Ok(())
        })();
        Box::pin(std::future::ready(res))
    }

    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
            let expires_at_utc = now_utc.plus_secs(ttl);
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .leases
                .entry(tenant.clone())
                .or_insert_with(|| StoredLease {
                    last_fencing_token: 0,
                    active: None,
                });

            if let Some(current) = &entry.active
                && !current.is_expired_at(now_utc)
            {
                return None;
            }

            entry.last_fencing_token = entry.last_fencing_token.saturating_add(1);
            let lease = Lease {
                tenant: tenant.clone(),
                owner_id: owner_id.to_owned(),
                fencing_token: entry.last_fencing_token,
                expires_at_utc,
            };
            entry.active = Some(lease.clone());
            Some(lease)
        });
        Box::pin(std::future::ready(res))
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>> {
        let res = (|| {
            lease.tenant.validate()?;
            let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.leases.get_mut(&lease.tenant) else {
                return Err(StoreError::LeaseLost {
                    tenant: lease.tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            };
            let Some(active) = &mut entry.active else {
                return Err(StoreError::LeaseLost {
                    tenant: lease.tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            };
            if active.owner_id != lease.owner_id
                || active.fencing_token != lease.fencing_token
                || active.is_expired_at(now_utc)
            {
                return Err(StoreError::LeaseLost {
                    tenant: lease.tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            }
            active.expires_at_utc = now_utc.plus_secs(ttl);
            Ok(active.clone())
        })();
        Box::pin(std::future::ready(res))
    }

    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = lease.tenant.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.leases.get_mut(&lease.tenant)
                && let Some(active) = &entry.active
                && active.owner_id == lease.owner_id
                && active.fencing_token == lease.fencing_token
            {
                entry.active = None;
            }
        });
        Box::pin(std::future::ready(res))
    }

    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.health.get(tenant).cloned()
        });
        Box::pin(std::future::ready(res))
    }

    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.health.insert(tenant.clone(), health.clone());
        });
        Box::pin(std::future::ready(res))
    }

    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = (|| {
            tenant.validate()?;
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let active = guard
                .leases
                .get(tenant)
                .and_then(|entry| entry.active.as_ref());
            let Some(active) = active else {
                return Err(StoreError::LeaseLost {
                    tenant: tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            };
            if active.owner_id != lease.owner_id || active.fencing_token != lease.fencing_token {
                return Err(StoreError::LeaseLost {
                    tenant: tenant.clone(),
                    expected_token: lease.fencing_token,
                });
            }
            guard.cursors.insert(tenant.clone(), cursor.clone());
            Ok(())
        })();
        Box::pin(std::future::ready(res))
    }

    fn get_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<WatchState>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.watches.get(tenant).cloned()
        });
        Box::pin(std::future::ready(res))
    }

    fn put_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        watch: &'a WatchState,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant
            .validate()
            .and_then(|()| watch.validate())
            .map_err(StoreError::from)
            .map(|()| {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.watches.insert(tenant.clone(), watch.clone());
            });
        Box::pin(std::future::ready(res))
    }

    fn delete_watch<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.watches.remove(tenant);
        });
        Box::pin(std::future::ready(res))
    }

    fn get_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ActionReceipt>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .action_receipts
                .get(&(tenant.clone(), idempotency_key.to_owned()))
                .cloned()
        });
        Box::pin(std::future::ready(res))
    }

    fn put_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
        receipt: &'a ActionReceipt,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .action_receipts
                .entry((tenant.clone(), idempotency_key.to_owned()))
                .or_insert_with(|| receipt.clone());
        });
        Box::pin(std::future::ready(res))
    }

    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = meta.validate().map_err(StoreError::from).map(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.connections.insert(meta.tenant.clone(), meta.clone());
        });
        Box::pin(std::future::ready(res))
    }

    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.connections.get(tenant).cloned()
        });
        Box::pin(std::future::ready(res))
    }

    fn list_connections<'a>(
        &'a self,
        scope: &'a ScopeId,
    ) -> BoxFuture<'a, Result<Vec<ConnectionMeta>, StoreError>> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let list = guard
            .connections
            .values()
            .filter(|meta| &meta.tenant.scope == scope)
            .cloned()
            .collect();
        Box::pin(std::future::ready(Ok(list)))
    }

    fn update_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
        update: &'a (dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).and_then(|()| {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(current) = guard.connections.get(tenant) else {
                return Err(StoreError::ConnectionNotFound(tenant.clone()));
            };
            let mut next = current.clone();
            update(&mut next);
            next.validate()?;
            guard.connections.insert(tenant.clone(), next.clone());
            Ok(next)
        });
        Box::pin(std::future::ready(res))
    }
}

/// Thread-safe in-memory [`SecretStore`] keyed by `(TenantKey, key)`.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    secrets: Mutex<BTreeMap<(TenantKey, String), String>>,
}

impl InMemorySecretStore {
    /// Creates an empty secret store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronously inserts or replaces a secret for `(tenant, key)`.
    pub fn insert(&self, tenant: &TenantKey, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert((tenant.clone(), key.into()), value.into());
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<String, SecretError>> {
        let guard = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        let res = guard
            .get(&(tenant.clone(), key.to_owned()))
            .cloned()
            .ok_or_else(|| SecretError::NotFound {
                tenant: tenant.clone(),
                key: key.to_owned(),
            });
        Box::pin(std::future::ready(res))
    }

    fn put_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        let mut guard = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert((tenant.clone(), key.to_owned()), value.to_owned());
        Box::pin(std::future::ready(Ok(())))
    }

    fn delete_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        let mut guard = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(&(tenant.clone(), key.to_owned()));
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Thread-safe in-memory [`EventSink`] recording emitted [`SignalEvent`] items in arrival order.
///
/// Unlike deduplicating databases, `InMemoryEventSink` appends every event passed
/// to `emit_batch` verbatim so tests and simulations verify directly that the
/// runtime itself never emits duplicates downstream.
#[derive(Debug, Default)]
pub struct InMemoryEventSink {
    events: Mutex<Vec<SignalEvent>>,
}

impl InMemoryEventSink {
    /// Creates an empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned snapshot of all emitted events across all tenants.
    pub fn events(&self) -> Vec<SignalEvent> {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    /// Returns all emitted events belonging to `tenant`.
    pub fn events_for_tenant(&self, tenant: &TenantKey) -> Vec<SignalEvent> {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .filter(|ev| &ev.tenant == tenant)
            .cloned()
            .collect()
    }

    /// Returns the total count of emitted events.
    pub fn len(&self) -> usize {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Returns `true` if no events have been emitted yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EventSink for InMemoryEventSink {
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>> {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.extend(events.iter().cloned());
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Queued outcome yielded by [`MockConnector::pull`].
#[derive(Debug, Clone)]
pub enum MockResponse {
    /// Successful batch response.
    Batch(SyncBatch),
    /// Simulated upstream failure with explicit [`RetryDirective`](opensecond_connector_core::RetryDirective).
    Error(ConnectorError),
}

/// Deterministic scripted [`IngestConnector`] for unit tests, simulations, and walkthroughs.
#[derive(Debug)]
pub struct MockConnector {
    manifest: ConnectorManifest,
    responses: Mutex<BTreeMap<TenantKey, VecDeque<MockResponse>>>,
    health_results: Mutex<BTreeMap<TenantKey, Result<(), ConnectorError>>>,
    pull_log: Mutex<Vec<(TenantKey, Option<String>)>>,
}

impl MockConnector {
    /// Creates a mock connector exposing `manifest`.
    pub fn new(manifest: ConnectorManifest) -> Self {
        Self {
            manifest,
            responses: Mutex::new(BTreeMap::new()),
            health_results: Mutex::new(BTreeMap::new()),
            pull_log: Mutex::new(Vec::new()),
        }
    }

    /// Enqueues a scripted [`SyncBatch`] for the next `pull` of `tenant`.
    pub fn push_batch(&self, tenant: &TenantKey, batch: SyncBatch) {
        let mut guard = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .entry(tenant.clone())
            .or_default()
            .push_back(MockResponse::Batch(batch));
    }

    /// Enqueues a scripted [`ConnectorError`] for the next `pull` of `tenant`.
    pub fn push_error(&self, tenant: &TenantKey, error: ConnectorError) {
        let mut guard = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .entry(tenant.clone())
            .or_default()
            .push_back(MockResponse::Error(error));
    }

    /// Configures the result returned by `health_check` for `tenant`.
    pub fn set_health_result(&self, tenant: &TenantKey, result: Result<(), ConnectorError>) {
        let mut guard = self
            .health_results
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(tenant.clone(), result);
    }

    /// Returns how many times `pull` was called for `tenant`.
    pub fn pull_count(&self, tenant: &TenantKey) -> usize {
        let guard = self.pull_log.lock().unwrap_or_else(PoisonError::into_inner);
        guard.iter().filter(|(t, _)| t == tenant).count()
    }

    /// Returns the sequence of cursor tokens passed into `pull` for `tenant`.
    pub fn observed_cursors(&self, tenant: &TenantKey) -> Vec<Option<String>> {
        let guard = self.pull_log.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .filter(|(t, _)| t == tenant)
            .map(|(_, cursor)| cursor.clone())
            .collect()
    }
}

impl IngestConnector for MockConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>> {
        {
            let mut log = self.pull_log.lock().unwrap_or_else(PoisonError::into_inner);
            log.push((tenant.clone(), cursor.map(|c| c.token.clone())));
        }

        let next = {
            let mut queue_map = self
                .responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue_map.get_mut(tenant).and_then(VecDeque::pop_front)
        };

        let res = match next {
            Some(MockResponse::Batch(batch)) => Ok(batch),
            Some(MockResponse::Error(err)) => Err(err),
            None => Ok(SyncBatch::empty(cursor.cloned())),
        };
        Box::pin(std::future::ready(res))
    }

    fn health_check<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        let res = {
            let guard = self
                .health_results
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get(tenant).cloned().unwrap_or(Ok(()))
        };
        Box::pin(std::future::ready(res))
    }
}

/// Deterministic scripted [`WatchConnector`] for unit tests and simulations.
#[derive(Debug)]
pub struct MockWatchConnector {
    manifest: ConnectorManifest,
    ensure_responses: Mutex<BTreeMap<TenantKey, VecDeque<Result<WatchState, ConnectorError>>>>,
    ensure_calls: Mutex<Vec<TenantKey>>,
    stop_calls: Mutex<Vec<(TenantKey, String)>>,
}

impl MockWatchConnector {
    /// Creates a mock watch connector exposing `manifest`.
    pub fn new(manifest: ConnectorManifest) -> Self {
        Self {
            manifest,
            ensure_responses: Mutex::new(BTreeMap::new()),
            ensure_calls: Mutex::new(Vec::new()),
            stop_calls: Mutex::new(Vec::new()),
        }
    }

    /// Enqueues a scripted [`WatchState`] or [`ConnectorError`] for the next `ensure_watch`.
    pub fn push_result(&self, tenant: &TenantKey, result: Result<WatchState, ConnectorError>) {
        let mut guard = self
            .ensure_responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.entry(tenant.clone()).or_default().push_back(result);
    }

    /// Returns the number of `ensure_watch` invocations recorded for `tenant`.
    pub fn ensure_count(&self, tenant: &TenantKey) -> usize {
        let guard = self
            .ensure_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.iter().filter(|t| *t == tenant).count()
    }

    /// Returns the `(tenant, watch_id)` pairs passed to `stop_watch`.
    pub fn stopped_watches(&self) -> Vec<(TenantKey, String)> {
        let guard = self
            .stop_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }
}

impl WatchConnector for MockWatchConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn ensure_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _existing: Option<&'a WatchState>,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<WatchState, ConnectorError>> {
        {
            let mut log = self
                .ensure_calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            log.push(tenant.clone());
        }
        let next = {
            let mut map = self
                .ensure_responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.get_mut(tenant).and_then(VecDeque::pop_front)
        };
        let res = next.unwrap_or_else(|| {
            Err(ConnectorError::fatal(format!(
                "no scripted watch response for `{tenant}`"
            )))
        });
        Box::pin(std::future::ready(res))
    }

    fn stop_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: &'a WatchState,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        let mut guard = self
            .stop_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.push((tenant.clone(), existing.watch_id.clone()));
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Deterministic scripted [`ActionConnector`] for testing idempotent outbound execution.
#[derive(Debug)]
pub struct MockActionConnector {
    manifest: ConnectorManifest,
    responses: Mutex<BTreeMap<TenantKey, VecDeque<Result<ActionReceipt, ConnectorError>>>>,
    executed_requests: Mutex<Vec<ActionRequest>>,
}

impl MockActionConnector {
    /// Creates a mock action connector exposing `manifest`.
    pub fn new(manifest: ConnectorManifest) -> Self {
        Self {
            manifest,
            responses: Mutex::new(BTreeMap::new()),
            executed_requests: Mutex::new(Vec::new()),
        }
    }

    /// Enqueues a scripted receipt or error for `tenant`.
    pub fn push_result(&self, tenant: &TenantKey, result: Result<ActionReceipt, ConnectorError>) {
        let mut guard = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.entry(tenant.clone()).or_default().push_back(result);
    }

    /// Returns all [`ActionRequest`] invocations that actually reached `execute`.
    pub fn executed_requests(&self) -> Vec<ActionRequest> {
        let guard = self
            .executed_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }
}

impl ActionConnector for MockActionConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>> {
        {
            let mut log = self
                .executed_requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            log.push(request.clone());
        }
        let next = {
            let mut map = self
                .responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.get_mut(&request.tenant).and_then(VecDeque::pop_front)
        };
        let res = next.unwrap_or_else(|| {
            Ok(ActionReceipt::new(
                Some(format!("ext-{}", request.idempotency_key)),
                Timestamp::now(),
            ))
        });
        Box::pin(std::future::ready(res))
    }
}
