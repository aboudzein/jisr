//! Paused and snoozed connections are skipped cleanly without counting failures.

use std::sync::Arc;

use opensecond_connector_core::{
    AuthFlow, BoxFuture, ConnectionHealth, ConnectionMeta, ConnectorManifest, Cursor,
    ExternalIdentity, HealthStatus, Lease, SignalEvent, SignalKind, StateStore, StoreError,
    SyncBatch, TenantKey, Timestamp,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, MockConnector, RuntimeConfig, SyncOutcome,
};
use serde_json::json;

fn event(tenant: &TenantKey, ext_id: &str, ts: Timestamp) -> SignalEvent {
    SignalEvent::new(
        tenant.clone(),
        "gmail",
        "acct@example.com",
        ext_id,
        ts,
        ts,
        SignalKind::Message,
        "hello",
    )
}

#[tokio::test]
async fn paused_and_snoozed_connections_skip_sync_without_failures() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let sink = Arc::new(InMemoryEventSink::new());
    let connector = Arc::new(MockConnector::new(ConnectorManifest::new(
        "gmail",
        "Gmail",
        "Test",
        AuthFlow::OAuth2Pkce,
    )));
    let tenant = TenantKey::new("org_acme", "gmail-u1");
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![event(&tenant, "m-1", t0)],
            Some(Cursor::new("c1", t0)),
            false,
        ),
    );

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("w1"),
        state.clone(),
        Arc::new(InMemorySecretStore::new()),
        sink.clone(),
    )
    .with_clock(clock.clone());
    runtime
        .register_connector(connector.clone())
        .expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail").with_owner_id("u1"))
        .expect("bind");

    // Pause creates the metadata row from the binding and blocks sync.
    let paused = runtime
        .pause_connection(&tenant, Some("u1"))
        .await
        .expect("pause");
    assert!(paused.is_paused());
    assert_eq!(paused.owner_id.as_deref(), Some("u1"));
    assert_eq!(
        runtime.sync_once(&tenant).await.expect("paused"),
        SyncOutcome::Paused {
            resume_at_utc: None
        }
    );
    assert_eq!(connector.pull_count(&tenant), 0);
    assert!(state.get_health(&tenant).await.expect("health").is_none());
    assert_eq!(
        runtime.health(&tenant).await.expect("health").status,
        HealthStatus::Ok
    );

    // Snooze for one hour: skipped until the deadline, then sync resumes on its own.
    runtime.resume_connection(&tenant).await.expect("resume");
    let snoozed = runtime
        .snooze_connection(&tenant, 3_600)
        .await
        .expect("snooze");
    let until = t0.plus_secs(3_600);
    assert_eq!(snoozed.snoozed_until_utc, Some(until));
    assert_eq!(
        runtime.sync_once(&tenant).await.expect("snoozed"),
        SyncOutcome::Paused {
            resume_at_utc: Some(until)
        }
    );
    assert_eq!(connector.pull_count(&tenant), 0);

    clock.set(until);
    assert!(matches!(
        runtime.sync_once(&tenant).await.expect("synced"),
        SyncOutcome::Synced { emitted: 1, .. }
    ));
    let health = state
        .get_health(&tenant)
        .await
        .expect("health")
        .expect("set");
    assert_eq!(health.consecutive_failures, 0);
}

/// Store implementing only the required methods plus metadata get/put, so the
/// trait's default read-modify-write lifecycle methods are exercised.
#[derive(Default)]
struct MinimalStore {
    inner: InMemoryStateStore,
}

impl StateStore for MinimalStore {
    fn get_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<Cursor>, StoreError>> {
        self.inner.get_cursor(tenant)
    }
    fn put_cursor<'a>(
        &'a self,
        tenant: &'a TenantKey,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.put_cursor(tenant, cursor)
    }
    fn is_duplicate<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identity: &'a ExternalIdentity,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.is_duplicate(tenant, identity)
    }
    fn mark_seen<'a>(
        &'a self,
        tenant: &'a TenantKey,
        identities: &'a [ExternalIdentity],
        seen_at_utc: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.mark_seen(tenant, identities, seen_at_utc)
    }
    fn acquire_lease<'a>(
        &'a self,
        tenant: &'a TenantKey,
        owner_id: &'a str,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Option<Lease>, StoreError>> {
        self.inner
            .acquire_lease(tenant, owner_id, now_utc, ttl_secs)
    }
    fn renew_lease<'a>(
        &'a self,
        lease: &'a Lease,
        now_utc: Timestamp,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<Lease, StoreError>> {
        self.inner.renew_lease(lease, now_utc, ttl_secs)
    }
    fn release_lease<'a>(&'a self, lease: &'a Lease) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.release_lease(lease)
    }
    fn get_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionHealth>, StoreError>> {
        self.inner.get_health(tenant)
    }
    fn put_health<'a>(
        &'a self,
        tenant: &'a TenantKey,
        health: &'a ConnectionHealth,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.put_health(tenant, health)
    }
    fn put_connection_meta<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.put_connection_meta(meta)
    }
    fn get_connection_meta<'a>(
        &'a self,
        tenant: &'a TenantKey,
    ) -> BoxFuture<'a, Result<Option<ConnectionMeta>, StoreError>> {
        self.inner.get_connection_meta(tenant)
    }
}

async fn exercise_lifecycle(store: &dyn StateStore) {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
    let tenant = TenantKey::new("org_acme", "github-u1");

    assert_eq!(
        store.pause_connection(&tenant, None, t0).await,
        Err(StoreError::ConnectionNotFound(tenant.clone()))
    );

    store
        .put_connection_meta(&ConnectionMeta::new(tenant.clone(), "github", t0))
        .await
        .expect("put");

    let paused = store
        .pause_connection(&tenant, Some("ops"), t0.plus_secs(1))
        .await
        .expect("pause");
    assert_eq!(paused.paused_by.as_deref(), Some("ops"));

    let scope = json!({ "repositories": ["acme/web"] });
    store
        .set_connection_scope(&tenant, Some(&scope), t0.plus_secs(2))
        .await
        .expect("scope");
    store
        .snooze_connection(&tenant, Some(t0.plus_secs(600)), t0.plus_secs(3))
        .await
        .expect("snooze");

    let stored = store
        .get_connection_meta(&tenant)
        .await
        .expect("get")
        .expect("present");
    assert!(stored.is_paused());
    assert_eq!(stored.scope, Some(scope));
    assert_eq!(stored.snoozed_until_utc, Some(t0.plus_secs(600)));
    assert_eq!(stored.updated_at_utc, t0.plus_secs(3));

    let resumed = store
        .resume_connection(&tenant, t0.plus_secs(4))
        .await
        .expect("resume");
    assert!(!resumed.is_sync_suspended_at(t0.plus_secs(4)));
    assert_eq!(
        store.get_connection_meta(&tenant).await.expect("get"),
        Some(resumed)
    );
}

#[tokio::test]
async fn lifecycle_methods_work_on_default_and_overridden_stores() {
    exercise_lifecycle(&MinimalStore::default()).await;
    exercise_lifecycle(&InMemoryStateStore::new()).await;
    let arc: Arc<dyn StateStore> = Arc::new(InMemoryStateStore::new());
    exercise_lifecycle(&arc).await;
}
