//! Parity, persistence, crash-recovery, lease-fencing, and multi-tenant isolation
//! tests for [`SqliteStore`].
//!
//! Every core runtime scenario is executed identically across BOTH
//! `InMemoryStateStore` + `InMemoryEventSink` and `SqliteStore` (in-memory and
//! file-backed WAL databases) to prove behavioral parity.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use opensecond_connector_core::{
    ActionReceipt, AttachmentRef, AuthFlow, BoxFuture, ConnectionHealth, ConnectionMeta,
    ConnectorError, ConnectorManifest, Cursor, EventSink, ExternalIdentity, HealthStatus, Lease,
    PushHint, ScopeId, SignalEvent, SignalKind, StateStore, StoreError, SyncBatch, TenantKey,
    Timestamp, WatchState,
};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, MockConnector, RuntimeConfig, SyncOutcome,
};
use opensecond_connector_sqlite::SqliteStore;
use serde_json::json;

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new(prefix: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "opensecond-connector-sqlite-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("nested").join("connectors.db")
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CrashBeforeCursorWrapper<S> {
    inner: Arc<S>,
    fail_cursor: AtomicBool,
}

impl<S> CrashBeforeCursorWrapper<S> {
    fn new(inner: Arc<S>) -> Self {
        Self {
            inner,
            fail_cursor: AtomicBool::new(true),
        }
    }
}

impl<S: StateStore> StateStore for CrashBeforeCursorWrapper<S> {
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
        if self.fail_cursor.swap(false, Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(StoreError::Backend(
                "simulated process crash before put_cursor".to_owned(),
            ))));
        }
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
}

fn manifest(id: &str) -> ConnectorManifest {
    ConnectorManifest::new(id, id, "Test connector", AuthFlow::OAuth2Pkce)
}

fn rich_event(tenant: &TenantKey, ext_id: &str, ts: Timestamp, body: &str) -> SignalEvent {
    SignalEvent::new(
        tenant.clone(),
        "gmail",
        "ops@northwind.example",
        ext_id,
        ts,
        ts.plus_secs(1),
        SignalKind::Message,
        body,
    )
    .with_thread_key("thr-99")
    .with_sender_key("alice@example.com")
    .with_header("subject", "Deployment Notice")
    .with_attachment(
        AttachmentRef::new("att-1", "text/plain")
            .with_filename("notes.txt")
            .with_size_bytes(128)
            .with_locator("gmail://att-1"),
    )
    .with_metadata("priority", json!("high"))
}

async fn run_parity_suite<S, K, F>(state: Arc<S>, sink: Arc<K>, count_tenant: F)
where
    S: StateStore + 'static,
    K: EventSink + 'static,
    F: Fn(&TenantKey) -> usize,
{
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let secrets = Arc::new(InMemorySecretStore::new());
    let tenant_a = TenantKey::owner("gmail-primary");
    let tenant_b = TenantKey::new("org_northwind", "gmail-primary");
    let connector = Arc::new(MockConnector::new(manifest("gmail")));

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("parity-w1"),
        state.clone(),
        secrets,
        sink,
    )
    .with_clock(clock.clone());
    runtime
        .register_connector(connector.clone())
        .expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant_a.clone(), "gmail"))
        .expect("bind tenant A");
    runtime
        .bind_connection(ConnectionBinding::new(tenant_b.clone(), "gmail"))
        .expect("bind tenant B");

    assert_sync_and_isolation_parity(
        &runtime,
        &state,
        &connector,
        &tenant_a,
        &tenant_b,
        t0,
        &count_tenant,
    )
    .await;
    assert_lease_and_backoff_parity(&runtime, &state, &connector, &clock, &tenant_a, t0).await;
}

async fn assert_sync_and_isolation_parity<S, K, F>(
    runtime: &ConnectorRuntime<S, InMemorySecretStore, K>,
    state: &Arc<S>,
    connector: &Arc<MockConnector>,
    tenant_a: &TenantKey,
    tenant_b: &TenantKey,
    t0: Timestamp,
    count_tenant: &F,
) where
    S: StateStore + 'static,
    K: EventSink + 'static,
    F: Fn(&TenantKey) -> usize,
{
    let ev1 = rich_event(tenant_a, "m-1", t0, "First signal");
    let ev2 = rich_event(tenant_a, "m-2", t0.plus_secs(5), "Second signal");
    let ev_b = rich_event(tenant_b, "m-1", t0, "Same external_id in org_northwind");

    connector.push_batch(
        tenant_a,
        SyncBatch::new(vec![ev1.clone()], Some(Cursor::new("cur-1", t0)), true),
    );
    connector.push_batch(
        tenant_a,
        SyncBatch::new(
            vec![ev1, ev2],
            Some(Cursor::new("cur-2", t0.plus_secs(5))),
            false,
        ),
    );
    connector.push_batch(
        tenant_b,
        SyncBatch::new(vec![ev_b], Some(Cursor::new("org-cur-1", t0)), false),
    );

    let res_a = runtime
        .handle_hint(&PushHint::new(tenant_a.clone(), t0))
        .await
        .expect("sync A");
    assert_eq!(
        res_a,
        SyncOutcome::Synced {
            emitted: 2,
            deduped: 1,
            pages: 2,
            cursor: Some(Cursor::new("cur-2", t0.plus_secs(5))),
        }
    );

    let res_b = runtime.sync_once(tenant_b).await.expect("sync B");
    assert_eq!(
        res_b,
        SyncOutcome::Synced {
            emitted: 1,
            deduped: 0,
            pages: 1,
            cursor: Some(Cursor::new("org-cur-1", t0)),
        }
    );

    assert_eq!(count_tenant(tenant_a), 2);
    assert_eq!(count_tenant(tenant_b), 1);
    assert_eq!(
        state
            .get_cursor(tenant_a)
            .await
            .expect("get A")
            .map(|c| c.token),
        Some("cur-2".to_owned())
    );
    assert_eq!(
        state
            .get_cursor(tenant_b)
            .await
            .expect("get B")
            .map(|c| c.token),
        Some("org-cur-1".to_owned())
    );
}

async fn assert_lease_and_backoff_parity<S, K>(
    runtime: &ConnectorRuntime<S, InMemorySecretStore, K>,
    state: &Arc<S>,
    connector: &Arc<MockConnector>,
    clock: &Arc<ManualClock>,
    tenant_a: &TenantKey,
    t0: Timestamp,
) where
    S: StateStore + 'static,
    K: EventSink + 'static,
{
    let lease_1 = state
        .acquire_lease(tenant_a, "w1", t0, 20)
        .await
        .expect("acquire 1")
        .expect("lease 1 granted");
    assert!(
        state
            .acquire_lease(tenant_a, "w2", t0.plus_secs(10), 20)
            .await
            .expect("contend")
            .is_none()
    );
    let renewed_1 = state
        .renew_lease(&lease_1, t0.plus_secs(10), 20)
        .await
        .expect("renew 1");
    assert_eq!(renewed_1.fencing_token, lease_1.fencing_token);

    let lease_2 = state
        .acquire_lease(tenant_a, "w2", t0.plus_secs(30), 20)
        .await
        .expect("acquire 2")
        .expect("lease 2 granted");
    assert!(lease_2.fencing_token > lease_1.fencing_token);
    assert!(matches!(
        state.renew_lease(&renewed_1, t0.plus_secs(30), 20).await,
        Err(StoreError::LeaseLost { .. })
    ));

    state
        .release_lease(&renewed_1)
        .await
        .expect("stale release no-op");
    assert!(
        state
            .acquire_lease(tenant_a, "w3", t0.plus_secs(35), 20)
            .await
            .expect("w3 blocked")
            .is_none()
    );
    state
        .release_lease(&lease_2)
        .await
        .expect("owner release succeeds");

    connector.push_error(tenant_a, ConnectorError::rate_limited(15, "429 backoff"));
    assert!(matches!(
        runtime.sync_once(tenant_a).await.expect("rate limit"),
        SyncOutcome::Failed { health, .. } if health.status == HealthStatus::Warn
    ));
    assert!(matches!(
        runtime.sync_once(tenant_a).await.expect("deferred"),
        SyncOutcome::Deferred { .. }
    ));
    clock.advance_secs(15);
    assert!(matches!(
        runtime.sync_once(tenant_a).await.expect("recovered"),
        SyncOutcome::Synced { .. }
    ));
}

#[tokio::test]
async fn parity_between_in_memory_and_sqlite_stores() {
    let mem_state = Arc::new(InMemoryStateStore::new());
    let mem_sink = Arc::new(InMemoryEventSink::new());
    run_parity_suite(mem_state, mem_sink.clone(), |t| {
        mem_sink.events_for_tenant(t).len()
    })
    .await;

    let sqlite_mem = Arc::new(SqliteStore::open_in_memory().expect("open sqlite in-memory"));
    run_parity_suite(sqlite_mem.clone(), sqlite_mem.clone(), |t| {
        sqlite_mem.count_events(t).expect("count sqlite")
    })
    .await;
}

struct RestartFixtures {
    t0: Timestamp,
    owner_t: TenantKey,
    northwind_t1: TenantKey,
    northwind_t2: TenantKey,
    ev_owner: SignalEvent,
    ev_nw1: SignalEvent,
    ev_nw2: SignalEvent,
}

async fn phase_1_crash_before_cursor(db_path: &std::path::Path, fx: &RestartFixtures) {
    let store = Arc::new(SqliteStore::open(db_path).expect("open file sqlite"));
    assert_eq!(store.schema_version().expect("schema version"), 2);
    assert_eq!(store.journal_mode().expect("journal mode"), "wal");
    assert!(store.foreign_keys_enabled().expect("foreign keys"));

    let crash_wrapper = Arc::new(CrashBeforeCursorWrapper::new(store.clone()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let connector = Arc::new(MockConnector::new(manifest("gmail")));
    connector.push_batch(
        &fx.owner_t,
        SyncBatch::new(
            vec![fx.ev_owner.clone()],
            Some(Cursor::new("cur-owner-1", fx.t0)),
            false,
        ),
    );
    connector.push_batch(
        &fx.northwind_t1,
        SyncBatch::new(
            vec![fx.ev_nw1.clone()],
            Some(Cursor::new("cur-nw-1", fx.t0)),
            false,
        ),
    );
    connector.push_batch(
        &fx.northwind_t2,
        SyncBatch::new(
            vec![fx.ev_nw2.clone()],
            Some(Cursor::new("cur-nw-2", fx.t0)),
            false,
        ),
    );

    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("proc-1"),
        crash_wrapper,
        secrets,
        store.clone(),
    )
    .with_clock(Arc::new(ManualClock::new(fx.t0)));
    rt.register_connector(connector).expect("register");
    rt.bind_connection(ConnectionBinding::new(fx.owner_t.clone(), "gmail"))
        .expect("bind owner");
    rt.bind_connection(ConnectionBinding::new(fx.northwind_t1.clone(), "gmail"))
        .expect("bind nw1");
    rt.bind_connection(ConnectionBinding::new(fx.northwind_t2.clone(), "gmail"))
        .expect("bind nw2");

    let err = rt.sync_once(&fx.owner_t).await.expect_err("crash expected");
    assert!(matches!(
        err,
        opensecond_connector_runtime::RuntimeError::Store(_)
    ));
    assert!(
        store
            .get_cursor(&fx.owner_t)
            .await
            .expect("cursor")
            .is_none()
    );
    assert_eq!(store.count_events(&fx.owner_t).expect("count"), 1);

    assert!(matches!(
        rt.sync_once(&fx.northwind_t1).await.expect("nw1"),
        SyncOutcome::Synced { emitted: 1, .. }
    ));
    assert!(matches!(
        rt.sync_once(&fx.northwind_t2).await.expect("nw2"),
        SyncOutcome::Synced { emitted: 1, .. }
    ));
}

#[tokio::test]
async fn file_backed_wal_restart_crash_recovery_and_scope_queries() {
    let dir = TempDbDir::new("restart");
    let db_path = dir.db_path();
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 15, 0, 0);

    let owner_t = TenantKey::owner("gmail-local");
    let northwind_t1 = TenantKey::new("org_northwind", "slack-eng");
    let northwind_t2 = TenantKey::new("org_northwind", "gmail-support");
    let fx = RestartFixtures {
        t0,
        ev_owner: rich_event(&owner_t, "e-1", t0, "Owner signal"),
        ev_nw1: rich_event(&northwind_t1, "e-2", t0, "Northwind Slack"),
        ev_nw2: rich_event(&northwind_t2, "e-3", t0, "Northwind Gmail"),
        owner_t,
        northwind_t1,
        northwind_t2,
    };

    phase_1_crash_before_cursor(&db_path, &fx).await;

    let reopened = Arc::new(SqliteStore::open(&db_path).expect("reopen file sqlite"));
    assert_eq!(reopened.schema_version().expect("version still 2"), 2);
    assert_eq!(reopened.journal_mode().expect("still wal"), "wal");

    let secrets = Arc::new(InMemorySecretStore::new());
    let connector = Arc::new(MockConnector::new(manifest("gmail")));
    connector.push_batch(
        &fx.owner_t,
        SyncBatch::new(
            vec![fx.ev_owner.clone()],
            Some(Cursor::new("cur-owner-1", t0)),
            false,
        ),
    );

    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("proc-2"),
        reopened.clone(),
        secrets,
        reopened.clone(),
    )
    .with_clock(Arc::new(ManualClock::new(t0.plus_secs(60))));
    rt.register_connector(connector).expect("register");
    rt.bind_connection(ConnectionBinding::new(fx.owner_t.clone(), "gmail"))
        .expect("bind owner");

    let recovered = rt.sync_once(&fx.owner_t).await.expect("replay succeeds");
    assert_eq!(
        recovered,
        SyncOutcome::Synced {
            emitted: 0,
            deduped: 1,
            pages: 1,
            cursor: Some(Cursor::new("cur-owner-1", t0)),
        }
    );

    let owner_events = reopened.list_events(&fx.owner_t).expect("list owner");
    assert_eq!(owner_events, vec![fx.ev_owner]);

    let nw_events = reopened
        .list_events_in_scope(&ScopeId::new("org_northwind"))
        .expect("list org_northwind");
    assert_eq!(nw_events, vec![fx.ev_nw1, fx.ev_nw2]);

    let lease_after_reopen = reopened
        .acquire_lease(&fx.owner_t, "proc-2", t0.plus_secs(60), 30)
        .await
        .expect("acquire after reopen")
        .expect("granted");
    assert!(lease_after_reopen.fencing_token >= 2);
    reopened
        .release_lease(&lease_after_reopen)
        .await
        .expect("release");

    reopened
        .emit_batch(&owner_events)
        .await
        .expect("insert or ignore duplicate");
    assert_eq!(reopened.count_events(&fx.owner_t).expect("count"), 1);
}

#[tokio::test]
async fn sqlite_v2_watches_fenced_cursors_receipts_and_connections() {
    let store = SqliteStore::open_in_memory().expect("open sqlite");
    assert_eq!(store.schema_version().expect("v2"), 2);

    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 19, 0, 0);
    let tenant = TenantKey::new("org_northwind", "gmail-u1");

    // 1. Fenced cursor check
    let l1 = store
        .acquire_lease(&tenant, "pod-a", t0, 30)
        .await
        .expect("l1")
        .expect("granted");
    store
        .put_cursor_fenced(&tenant, &l1, &Cursor::new("c1", t0))
        .await
        .expect("fenced put ok");
    let _l2 = store
        .acquire_lease(&tenant, "pod-b", t0.plus_secs(31), 30)
        .await
        .expect("l2")
        .expect("takeover");
    let stale = store
        .put_cursor_fenced(&tenant, &l1, &Cursor::new("stale", t0.plus_secs(32)))
        .await;
    assert!(matches!(stale, Err(StoreError::LeaseLost { .. })));

    // 2. Watch CRUD
    let watch = WatchState::new("sub-9", t0.plus_secs(7200), t0)
        .with_resource_id("topics/gmail")
        .with_metadata("historyId", json!("900"));
    store.put_watch(&tenant, &watch).await.expect("put watch");
    assert_eq!(
        store.get_watch(&tenant).await.expect("get watch"),
        Some(watch)
    );
    store.delete_watch(&tenant).await.expect("delete watch");
    assert!(store.get_watch(&tenant).await.expect("deleted").is_none());

    // 3. Action receipt idempotency
    let receipt = ActionReceipt::new(Some("msg-77".to_owned()), t0);
    store
        .put_action_receipt(&tenant, "idem-1", &receipt)
        .await
        .expect("put receipt");
    assert_eq!(
        store
            .get_action_receipt(&tenant, "idem-1")
            .await
            .expect("get receipt"),
        Some(receipt)
    );

    // 4. Connection metadata CRUD and scope listing
    let meta1 = ConnectionMeta::new(tenant.clone(), "gmail", t0)
        .with_owner_id("u1")
        .with_account_label("alice@northwind.example");
    let tenant2 = TenantKey::new("org_northwind", "slack-org");
    let meta2 = ConnectionMeta::new(tenant2.clone(), "slack", t0).with_enabled(false);
    let other_scope = TenantKey::new("org_beta", "gmail-u9");
    let meta3 = ConnectionMeta::new(other_scope, "gmail", t0);

    store.put_connection_meta(&meta1).await.expect("meta1");
    store.put_connection_meta(&meta2).await.expect("meta2");
    store.put_connection_meta(&meta3).await.expect("meta3");
    assert_eq!(
        store.get_connection_meta(&tenant).await.expect("get meta1"),
        Some(meta1.clone())
    );
    let list = store
        .list_connections(&tenant.scope)
        .await
        .expect("list scope");
    assert_eq!(list, vec![meta1, meta2]);
}
