//! Hexagonal async traits separating pure connector contracts from I/O adapters.
//!
//! `jisr-core` deliberately avoids proc-macro crates like `async-trait` and avoids
//! depending on `tokio`. Instead, traits return [`BoxFuture`], an alias for
//! `Pin<Box<dyn Future<Output = T> + Send + 'a>>` from `std::future` and
//! `std::pin`. Every async runtime (`tokio`, `smol`, `futures-executor`) executes
//! these futures natively.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::error::{ConnectorError, SecretError, SinkError, StoreError};
use crate::manifest::ConnectorManifest;
use crate::signal::{ExternalIdentity, SignalEvent};
use crate::sync::{ActionReceipt, ActionRequest, ConnectionHealth, Cursor, Lease, SyncBatch};
use crate::tenant::TenantKey;
use crate::time::Timestamp;

/// Heap-allocated `Send` future returned by `jisr-core` async port traits.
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
