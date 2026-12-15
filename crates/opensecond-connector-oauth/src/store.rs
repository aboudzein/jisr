//! Multi-tenant `OAuth` credential storage and distributed refresh-lock port.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use opensecond_connector_core::{BoxFuture, TenantKey, Timestamp};
use serde::{Deserialize, Serialize};

use crate::cipher::SealedEnvelope;
use crate::error::OAuthError;

/// Encrypted `OAuth` tokens and lifecycle state persisted per [`TenantKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOAuthRecord {
    /// Multi-tenant connection key owning these credentials.
    pub tenant: TenantKey,
    /// Configured provider identifier matching [`crate::OAuthProviderConfig::provider_id`].
    pub provider_id: String,
    /// Sealed access token bound to `tenant.to_string()` as `AAD`.
    pub access_token: SealedEnvelope,
    /// Sealed refresh token bound to `tenant.to_string()` as `AAD`, if issued.
    pub refresh_token: Option<SealedEnvelope>,
    /// Granted `OAuth` scopes.
    pub scopes: Vec<String>,
    /// `UTC` timestamp when `access_token` expires.
    pub expires_at_utc: Timestamp,
    /// Sticky flag indicating interactive re-authentication is required.
    pub reauth_required: bool,
    /// `UTC` timestamp of the last record mutation.
    pub updated_at_utc: Timestamp,
}

/// Exclusive per-tenant lock guarding token refresh across competing worker pods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshLock {
    /// Tenant whose credentials are locked for refresh.
    pub tenant: TenantKey,
    /// Identifier of the worker holding the lock.
    pub owner_id: String,
    /// Monotonically incremented fencing epoch.
    pub fencing_token: u64,
    /// `UTC` expiration timestamp after which another worker may steal the lock.
    pub expires_at_utc: Timestamp,
}

/// Durable storage backend for sealed `OAuth` tokens and exclusive refresh locks.
pub trait OAuthTokenStore: Send + Sync {
    /// Fetches the persisted [`StoredOAuthRecord`] for `tenant`, if any.
    fn get_record<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<StoredOAuthRecord>, OAuthError>>;

    /// Inserts or updates the [`StoredOAuthRecord`] for `record.tenant`.
    fn put_record<'a>(
        &'a self,
        record: &'a StoredOAuthRecord,
    ) -> BoxFuture<'a, Result<(), OAuthError>>;

    /// Deletes stored credentials for `tenant`, if present.
    fn delete_record<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), OAuthError>>;

    /// Updates `reauth_required` outside any rolled-back refresh transaction.
    fn mark_reauth_required<'a>(
        &'a self,
        tenant: &'a TenantKey,
        reauth_required: bool,
        updated_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), OAuthError>>;

    /// Attempts to acquire an exclusive refresh lock for `tenant` until `now_utc + ttl_secs`.
    fn acquire_refresh_lock<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<RefreshLock>, OAuthError>>;

    /// Releases a held refresh lock if `owner_id` and `fencing_token` still match.
    fn release_refresh_lock<'a>(
        &'a self,
        lock: &'a RefreshLock,
    ) -> BoxFuture<'a, Result<(), OAuthError>>;
}

impl<T: OAuthTokenStore + ?Sized> OAuthTokenStore for Arc<T> {
    fn get_record<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<StoredOAuthRecord>, OAuthError>> {
        (**self).get_record(tenant)
    }

    fn put_record<'a>(
        &'a self,
        record: &'a StoredOAuthRecord,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        (**self).put_record(record)
    }

    fn delete_record<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), OAuthError>> {
        (**self).delete_record(tenant)
    }

    fn mark_reauth_required<'a>(
        &'a self,
        tenant: &'a TenantKey,
        reauth_required: bool,
        updated_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        (**self).mark_reauth_required(tenant, reauth_required, updated_at_utc)
    }

    fn acquire_refresh_lock<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<RefreshLock>, OAuthError>> {
        (**self).acquire_refresh_lock(tenant, owner_id, now_utc, ttl_secs)
    }

    fn release_refresh_lock<'a>(
        &'a self,
        lock: &'a RefreshLock,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        (**self).release_refresh_lock(lock)
    }
}

#[derive(Debug, Clone)]
struct LockEntry {
    last_fencing_token: u64,
    active: Option<RefreshLock>,
}

#[derive(Debug, Default)]
struct StoreInner {
    records: BTreeMap<TenantKey, StoredOAuthRecord>,
    locks: BTreeMap<TenantKey, LockEntry>,
}

/// Thread-safe in-memory [`OAuthTokenStore`] for tests and single-process simulations.
#[derive(Debug, Default)]
pub struct InMemoryOAuthStore {
    inner: Mutex<StoreInner>,
}

impl InMemoryOAuthStore {
    /// Creates an empty in-memory `OAuth` token store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl OAuthTokenStore for InMemoryOAuthStore {
    fn get_record<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<StoredOAuthRecord>, OAuthError>> {
        let res = tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.records.get(tenant).cloned()
            });
        Box::pin(std::future::ready(res))
    }

    fn put_record<'a>(
        &'a self,
        record: &'a StoredOAuthRecord,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        let res = record
            .tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.records.insert(record.tenant.clone(), record.clone());
            });
        Box::pin(std::future::ready(res))
    }

    fn delete_record<'a>(&'a self, tenant: &'a TenantKey) -> BoxFuture<'a, Result<(), OAuthError>> {
        let res = tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.records.remove(tenant);
            });
        Box::pin(std::future::ready(res))
    }

    fn mark_reauth_required<'a>(
        &'a self,
        tenant: &'a TenantKey,
        reauth_required: bool,
        updated_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        let res = tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(rec) = guard.records.get_mut(tenant) {
                    rec.reauth_required = reauth_required;
                    rec.updated_at_utc = updated_at_utc;
                }
            });
        Box::pin(std::future::ready(res))
    }

    fn acquire_refresh_lock<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<RefreshLock>, OAuthError>> {
        let res = tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let entry = guard
                    .locks
                    .entry(tenant.clone())
                    .or_insert_with(|| LockEntry {
                        last_fencing_token: 0,
                        active: None,
                    });
                if let Some(active) = &entry.active
                    && !active.expires_at_utc.is_expired_at(now_utc)
                {
                    return None;
                }
                entry.last_fencing_token = entry.last_fencing_token.saturating_add(1);
                let lock = RefreshLock {
                    tenant: tenant.clone(),
                    owner_id: owner_id.to_owned(),
                    fencing_token: entry.last_fencing_token,
                    expires_at_utc: now_utc.plus_secs(ttl),
                };
                entry.active = Some(lock.clone());
                Some(lock)
            });
        Box::pin(std::future::ready(res))
    }

    fn release_refresh_lock<'a>(
        &'a self,
        lock: &'a RefreshLock,
    ) -> BoxFuture<'a, Result<(), OAuthError>> {
        let res = lock
            .tenant
            .validate()
            .map_err(|err| OAuthError::InvalidState(err.to_string()))
            .map(|()| {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.locks.get_mut(&lock.tenant)
                    && let Some(active) = &entry.active
                    && active.owner_id == lock.owner_id
                    && active.fencing_token == lock.fencing_token
                {
                    entry.active = None;
                }
            });
        Box::pin(std::future::ready(res))
    }
}
