//! Hexagonal async traits separating pure connector contracts from I/O adapters.
//!
//! `opensecond-connector-core` deliberately avoids proc-macro crates like `async-trait` and avoids
//! depending on `tokio`. Instead, traits return [`BoxFuture`], an alias for
//! `Pin<Box<dyn Future<Output = T> + Send + 'a>>` from `std::future` and
//! `std::pin`. Every async runtime (`tokio`, `smol`, `futures-executor`) executes
//! these futures natively.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;

use crate::discovery::DiscoverySummary;
use crate::error::{ConnectorError, SecretError, SinkError, StoreError};
use crate::manifest::ConnectorManifest;
use crate::signal::{AttachmentRef, ExternalIdentity, SignalEvent};
use crate::sync::{
    ActionReceipt, ActionRequest, ConnectionHealth, ConnectionMeta, Cursor, Lease, SyncBatch,
    WatchState,
};
use crate::tenant::{ScopeId, TenantKey};
use crate::time::Timestamp;

/// Heap-allocated `Send` future returned by `opensecond-connector-core` async port traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Inbound data-source connector capable of incremental cursor-based pulls.
pub trait IngestConnector: Send + Sync {
    /// Returns the declarative onboarding & capability manifest for this connector.
    fn manifest(&self) -> &ConnectorManifest;

    /// Pulls at most one page starting from `cursor` (`None` performs an initial backfill).
    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>>;

    /// Performs a lightweight credential/connectivity check for `tenant`.
    ///
    /// Connectors may override this with a cheap `/me` or token-introspection
    /// probe so `check_now` can verify recovery without pulling full batches.
    fn health_check<'a>(
        &'a self,
        _tenant: &'a TenantKey,
        _secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Outbound connector capable of executing idempotent write actions.
pub trait ActionConnector: Send + Sync {
    /// Returns the declarative onboarding & capability manifest for this connector.
    fn manifest(&self) -> &ConnectorManifest;

    /// Executes an idempotent [`ActionRequest`] using credentials from `secrets`.
    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>>;
}

/// Connector supporting managed push-watch or webhook subscription lifecycle renewal.
pub trait WatchConnector: Send + Sync {
    /// Returns the declarative onboarding & capability manifest for this connector.
    fn manifest(&self) -> &ConnectorManifest;

    /// Creates or renews the upstream push watch for `tenant`, returning updated [`WatchState`].
    fn ensure_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: Option<&'a WatchState>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<WatchState, ConnectorError>>;

    /// Cancels an active upstream push watch for `tenant`.
    fn stop_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: &'a WatchState,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>>;
}

/// Optional read-only connector that summarizes what a fresh connection can access.
///
/// Hosts call [`DiscoveryConnector::discover`] right after authorization to show a
/// short "found N items" summary and to offer resource choices for a connection `scope`.
pub trait DiscoveryConnector: Send + Sync {
    /// Returns the declarative onboarding & capability manifest for this connector.
    fn manifest(&self) -> &ConnectorManifest;

    /// Lists accessible upstream resources for `tenant` without mutating anything.
    fn discover<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<DiscoverySummary, ConnectorError>>;
}

/// Asynchronous resolver fetching binary attachment bytes referenced by an [`AttachmentRef`].
pub trait AttachmentResolver: Send + Sync {
    /// Downloads the raw attachment bytes for `tenant` and `attachment`.
    fn resolve_attachment<'a>(
        &'a self,
        tenant: &'a TenantKey,
        attachment: &'a AttachmentRef,
    ) -> BoxFuture<'a, Result<Vec<u8>, ConnectorError>>;
}

/// Durable multi-tenant state store for cursors, deduplication, leases, and health.
pub trait StateStore: Send + Sync {
    /// Fetches the current committed [`Cursor`] for `tenant`, if any.
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>>;

    /// Persists the committed [`Cursor`] for `tenant` (must only run after sink emit).
    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Returns `true` if `identity` has already been seen and committed for `tenant`.
    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Records `identities` as durably processed for `tenant` at `seen_at_utc`.
    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Attempts to acquire an exclusive lease for `tenant` until `now_utc + ttl_secs`.
    ///
    /// Returns `Ok(Some(lease))` with a strictly incremented `fencing_token` when
    /// no active lease exists or the previous lease has expired (`expires_at <= now_utc`).
    /// Returns `Ok(None)` when another active worker holds the lease.
    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>>;

    /// Extends an active lease held by `lease.owner_id` with `lease.fencing_token`.
    ///
    /// Returns [`StoreError::LeaseLost`] if the lease expired or was fenced by a newer owner.
    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>>;

    /// Releases a held lease if `lease.owner_id` and `lease.fencing_token` still match.
    ///
    /// Releasing a stale or already-expired lease is a safe no-op so cleanup paths
    /// never panic or erase a newer worker's active lock.
    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Fetches the persisted [`ConnectionHealth`] for `tenant`, if recorded.
    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>>;

    /// Persists the updated [`ConnectionHealth`] for `tenant`.
    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Persists the committed [`Cursor`] for `tenant` only if `lease` still holds the lock.
    ///
    /// Returns [`StoreError::LeaseLost`] if a newer worker has fenced this lease.
    /// Default implementations that do not support lease-fenced cursor writes forward
    /// to [`StateStore::put_cursor`].
    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.put_cursor(tenant, cursor)
    }

    /// Fetches persisted push-watch state for `tenant`, if any.
    fn get_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<WatchState>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| None);
        Box::pin(std::future::ready(res))
    }

    /// Persists push-watch state for `tenant`.
    fn put_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        watch: &'a WatchState,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant
            .validate()
            .and_then(|()| watch.validate())
            .map_err(StoreError::from);
        Box::pin(std::future::ready(res))
    }

    /// Deletes persisted push-watch state for `tenant`, if present.
    fn delete_watch<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from);
        Box::pin(std::future::ready(res))
    }

    /// Fetches a persisted outbound [`ActionReceipt`] by `(tenant, idempotency_key)`.
    fn get_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _idempotency_key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ActionReceipt>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| None);
        Box::pin(std::future::ready(res))
    }

    /// Persists an outbound [`ActionReceipt`] keyed by `(tenant, idempotency_key)`.
    fn put_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        _idempotency_key: &'a str,
        _receipt: &'a ActionReceipt,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = tenant.validate().map_err(StoreError::from);
        Box::pin(std::future::ready(res))
    }

    /// Persists or updates multi-tenant connection registry metadata.
    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = meta.validate().map_err(StoreError::from);
        Box::pin(std::future::ready(res))
    }

    /// Fetches persisted [`ConnectionMeta`] for `tenant`, if recorded.
    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        let res = tenant.validate().map_err(StoreError::from).map(|()| None);
        Box::pin(std::future::ready(res))
    }

    /// Lists all persisted [`ConnectionMeta`] entries registered under `scope`.
    fn list_connections<'a>(
        &'a self,
        _scope: &'a ScopeId,
    ) -> BoxFuture<'a, Result<Vec<ConnectionMeta>, StoreError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// Applies `update` to the persisted [`ConnectionMeta`] for `tenant` and stores the result.
    ///
    /// The default implementation is a read-modify-write over
    /// [`StateStore::get_connection_meta`] and [`StateStore::put_connection_meta`].
    /// Backends shared by several workers should override it with an atomic
    /// (transactional or row-locked) variant. `update` may be called more than once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ConnectionNotFound`] if no metadata exists for `tenant`,
    /// [`StoreError::Validation`] if the updated record is invalid, or a backend error.
    fn update_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
        update: &'a (dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            let Some(mut meta) = self.get_connection_meta(tenant).await? else {
                return Err(StoreError::ConnectionNotFound(tenant.clone()));
            };
            update(&mut meta);
            meta.validate()?;
            self.put_connection_meta(&meta).await?;
            Ok(meta)
        })
    }

    /// Pauses `tenant` at `now_utc`, recording the optional opaque actor `paused_by`.
    ///
    /// # Errors
    ///
    /// See [`StateStore::update_connection_meta`].
    fn pause_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        paused_by: Option<&'a str>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            let update = move |meta: &mut ConnectionMeta| {
                meta.pause(paused_by.map(str::to_owned), now_utc);
            };
            self.update_connection_meta(tenant, &update).await
        })
    }

    /// Resumes `tenant`, clearing both the pause marker and any snooze deadline.
    ///
    /// # Errors
    ///
    /// See [`StateStore::update_connection_meta`].
    fn resume_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            let update = move |meta: &mut ConnectionMeta| meta.resume(now_utc);
            self.update_connection_meta(tenant, &update).await
        })
    }

    /// Snoozes `tenant` until `until_utc` (`None` clears the snooze).
    ///
    /// # Errors
    ///
    /// See [`StateStore::update_connection_meta`].
    fn snooze_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        until_utc: Option<Timestamp>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            let update = move |meta: &mut ConnectionMeta| meta.snooze(until_utc, now_utc);
            self.update_connection_meta(tenant, &update).await
        })
    }

    /// Replaces the structured resource scope of `tenant` (`None` clears it).
    ///
    /// # Errors
    ///
    /// See [`StateStore::update_connection_meta`].
    fn set_connection_scope<'a>(
        &'a self,
        tenant: &'a TenantKey,
        scope: Option<&'a Value>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        Box::pin(async move {
            let update = move |meta: &mut ConnectionMeta| meta.set_scope(scope.cloned(), now_utc);
            self.update_connection_meta(tenant, &update).await
        })
    }
}

/// Multi-tenant credential and token store port.
pub trait SecretStore: Send + Sync {
    /// Retrieves a secret value for `(tenant, key)` or [`SecretError::NotFound`].
    fn get_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<String, SecretError>>;

    /// Stores or overwrites a secret value for `(tenant, key)`.
    fn put_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>>;

    /// Deletes a secret entry for `(tenant, key)` if present.
    fn delete_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>>;
}

/// Downstream consumer receiving canonical deduplicated [`SignalEvent`] batches.
pub trait EventSink: Send + Sync {
    /// Durably delivers `events` before the runtime commits the corresponding cursor.
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>>;
}

impl<T: IngestConnector + ?Sized> IngestConnector for Arc<T> {
    fn manifest(&self) -> &ConnectorManifest {
        (**self).manifest()
    }

    fn pull<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: Option<&'a Cursor>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<SyncBatch, ConnectorError>> {
        (**self).pull(tenant, cursor, secrets)
    }

    fn health_check<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        (**self).health_check(tenant, secrets)
    }
}

impl<T: ActionConnector + ?Sized> ActionConnector for Arc<T> {
    fn manifest(&self) -> &ConnectorManifest {
        (**self).manifest()
    }

    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<ActionReceipt, ConnectorError>> {
        (**self).execute(request, secrets)
    }
}

impl<T: WatchConnector + ?Sized> WatchConnector for Arc<T> {
    fn manifest(&self) -> &ConnectorManifest {
        (**self).manifest()
    }

    fn ensure_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: Option<&'a WatchState>,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<WatchState, ConnectorError>> {
        (**self).ensure_watch(tenant, existing, secrets)
    }

    fn stop_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        existing: &'a WatchState,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<(), ConnectorError>> {
        (**self).stop_watch(tenant, existing, secrets)
    }
}

impl<T: DiscoveryConnector + ?Sized> DiscoveryConnector for Arc<T> {
    fn manifest(&self) -> &ConnectorManifest {
        (**self).manifest()
    }

    fn discover<'a>(
        &'a self,
        tenant: &'a TenantKey,
        secrets: &'a dyn SecretStore,
    ) -> BoxFuture<'a, Result<DiscoverySummary, ConnectorError>> {
        (**self).discover(tenant, secrets)
    }
}

impl<T: AttachmentResolver + ?Sized> AttachmentResolver for Arc<T> {
    fn resolve_attachment<'a>(
        &'a self,
        tenant: &'a TenantKey,
        attachment: &'a AttachmentRef,
    ) -> BoxFuture<'a, Result<Vec<u8>, ConnectorError>> {
        (**self).resolve_attachment(tenant, attachment)
    }
}

impl<T: StateStore + ?Sized> StateStore for Arc<T> {
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>> {
        (**self).get_cursor(tenant)
    }

    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_cursor(tenant, cursor)
    }

    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        (**self).is_duplicate(tenant, identity)
    }

    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).mark_seen(tenant, identities, seen_at_utc)
    }

    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>> {
        (**self).acquire_lease(tenant, owner_id, now_utc, ttl_secs)
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>> {
        (**self).renew_lease(lease, now_utc, ttl_secs)
    }

    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).release_lease(lease)
    }

    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>> {
        (**self).get_health(tenant)
    }

    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_health(tenant, health)
    }

    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_cursor_fenced(tenant, lease, cursor)
    }

    fn get_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<WatchState>, StoreError>> {
        (**self).get_watch(tenant)
    }

    fn put_watch<'a>(
        &'a self,
        tenant: &'a TenantKey,
        watch: &'a WatchState,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_watch(tenant, watch)
    }

    fn delete_watch<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).delete_watch(tenant)
    }

    fn get_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ActionReceipt>, StoreError>> {
        (**self).get_action_receipt(tenant, idempotency_key)
    }

    fn put_action_receipt<'a>(
        &'a self,
        tenant: &'a TenantKey,
        idempotency_key: &'a str,
        receipt: &'a ActionReceipt,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_action_receipt(tenant, idempotency_key, receipt)
    }

    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        (**self).put_connection_meta(meta)
    }

    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        (**self).get_connection_meta(tenant)
    }

    fn list_connections<'a>(
        &'a self,
        scope: &'a ScopeId,
    ) -> BoxFuture<'a, Result<Vec<ConnectionMeta>, StoreError>> {
        (**self).list_connections(scope)
    }

    fn update_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
        update: &'a (dyn Fn(&mut ConnectionMeta) + Send + Sync),
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        (**self).update_connection_meta(tenant, update)
    }

    fn pause_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        paused_by: Option<&'a str>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        (**self).pause_connection(tenant, paused_by, now_utc)
    }

    fn resume_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        (**self).resume_connection(tenant, now_utc)
    }

    fn snooze_connection<'a>(
        &'a self,
        tenant: &'a TenantKey,
        until_utc: Option<Timestamp>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        (**self).snooze_connection(tenant, until_utc, now_utc)
    }

    fn set_connection_scope<'a>(
        &'a self,
        tenant: &'a TenantKey,
        scope: Option<&'a Value>,
        now_utc: Timestamp,
    ) -> BoxFuture<'a, Result<ConnectionMeta, StoreError>> {
        (**self).set_connection_scope(tenant, scope, now_utc)
    }
}

impl<T: SecretStore + ?Sized> SecretStore for Arc<T> {
    fn get_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<String, SecretError>> {
        (**self).get_secret(tenant, key)
    }

    fn put_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        (**self).put_secret(tenant, key, value)
    }

    fn delete_secret<'a>(
        &'a self,
        tenant: &'a TenantKey,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), SecretError>> {
        (**self).delete_secret(tenant, key)
    }
}

impl<T: EventSink + ?Sized> EventSink for Arc<T> {
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>> {
        (**self).emit_batch(events)
    }
}
