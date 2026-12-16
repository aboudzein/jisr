//! Schema validation tests plus live multi-pod PostgreSQL parity tests.
//!
//! Live PostgreSQL tests run whenever `CONNECTORS_TEST_DATABASE_URL` or `DATABASE_URL`
//! is set in the environment (for example in CI or against a local Docker container).

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use opensecond_connector_core::{
    ActionReceipt, AttachmentRef, AuthFlow, BoxFuture, ConnectionHealth, ConnectionMeta,
    ConnectorError, ConnectorManifest, Cursor, ExternalIdentity, HealthStatus, Lease, PushHint,
    SignalEvent, SignalKind, StateStore, StoreError, SyncBatch, TenantKey, Timestamp, WatchState,
};
use opensecond_connector_oauth::{
    LocalAesGcmCipher, OAuthTokenStore, SealedEnvelope, StoredOAuthRecord,
};
use opensecond_connector_postgres::{PostgresConfig, PostgresStore, validate_schema_name};
use opensecond_connector_runtime::{
    ConnectionBinding, ConnectorRuntime, InMemorySecretStore, ManualClock, MockConnector,
    RuntimeConfig, SyncOutcome,
};
use serde_json::json;

#[test]
fn validates_postgres_schema_identifiers_strictly() {
    assert_eq!(validate_schema_name("public").expect("public"), "public");
    assert_eq!(validate_schema_name("harness").expect("harness"), "harness");
    assert_eq!(
        validate_schema_name("tenant_v2").expect("tenant_v2"),
        "tenant_v2"
    );

    for bad in [
        "",
        "1abc",
        "bad-name",
        "UpperCase",
        "a; DROP TABLE users;--",
        "has space",
        &"a".repeat(64),
    ] {
        assert!(
            validate_schema_name(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }
}

fn test_database_url() -> Option<String> {
    env::var("CONNECTORS_TEST_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn unique_test_schema() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("connector_test_{}_{n}", std::process::id())
}

async fn drop_schema(store: &PostgresStore) {
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", store.schema());
    let _ = sqlx::query(&sql).execute(store.pool()).await;
}

fn test_manifest(id: &str) -> ConnectorManifest {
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
    .with_thread_key("thr-1")
    .with_sender_key("alice@example.com")
    .with_header("subject", "Deployment")
    .with_attachment(
        AttachmentRef::new("att-1", "application/pdf")
            .with_filename("spec.pdf")
            .with_size_bytes(256)
            .with_locator("gmail://att-1"),
    )
    .with_metadata("priority", json!("high"))
}

struct CrashBeforeCursorWrapper<S> {
    inner: Arc<S>,
    fail: AtomicBool,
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
        if self.fail.swap(false, Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(StoreError::Backend(
                "simulated crash".to_owned(),
            ))));
        }
        self.inner.put_cursor(tenant, cursor)
    }

    fn put_cursor_fenced<'a>(
        &'a self,
        tenant: &'a TenantKey,
        lease: &'a Lease,
        cursor: &'a Cursor,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        if self.fail.swap(false, Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(StoreError::Backend(
                "simulated fenced crash".to_owned(),
            ))));
        }
        self.inner.put_cursor_fenced(tenant, lease, cursor)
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

#[tokio::test]
async fn live_postgres_parity_leases_watches_receipts_and_oauth() {
    let Some(db_url) = test_database_url() else {
        eprintln!(
            "skipping live postgres parity test (CONNECTORS_TEST_DATABASE_URL / DATABASE_URL unset)"
        );
        return;
    };

    let schema = unique_test_schema();
    let store = Arc::new(
        PostgresStore::connect(&db_url, PostgresConfig::new().with_schema(&schema))
            .await
            .expect("connect postgres"),
    );

    let res = run_live_suite(&db_url, &store).await;
    drop_schema(&store).await;
    res.expect("live postgres parity suite");
}

async fn run_live_suite(
    db_url: &str,
    store: &Arc<PostgresStore>,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(store.schema_version().await?, 2);

    let second_conn = PostgresStore::connect(
        db_url,
        PostgresConfig::new()
            .with_schema(store.schema())
            .with_create_schema_if_missing(false),
    )
    .await?;
    assert_eq!(second_conn.schema_version().await?, 2);

    let t0 = Timestamp::from_ymdhms(2026, 12, 10, 14, 0, 0);
    let tenant_a = TenantKey::new("org_northwind", "gmail-a");
    let tenant_b = TenantKey::new("org_beta", "gmail-b");

    assert_sync_and_backoff(store, &tenant_a, &tenant_b, t0).await?;
    assert_leases_and_lifecycle(store, &tenant_a, t0).await?;
    assert_oauth_token_store(store, &tenant_a, t0).await?;
    Ok(())
}

async fn assert_sync_and_backoff(
    store: &Arc<PostgresStore>,
    tenant_a: &TenantKey,
    tenant_b: &TenantKey,
    t0: Timestamp,
) -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(ManualClock::new(t0));
    let secrets = Arc::new(InMemorySecretStore::new());

    let crash_wrapper = Arc::new(CrashBeforeCursorWrapper {
        inner: store.clone(),
        fail: AtomicBool::new(true),
    });
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));
    let ev1 = rich_event(tenant_a, "m-1", t0, "First");
    let ev2 = rich_event(tenant_a, "m-2", t0.plus_secs(5), "Second");
    let batch = SyncBatch::new(
        vec![ev1.clone(), ev2.clone()],
        Some(Cursor::new("hist-2", t0.plus_secs(5))),
        false,
    );
    connector.push_batch(tenant_a, batch.clone());
    connector.push_batch(tenant_a, batch);

    let mut rt_crash = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("pod-crash"),
        crash_wrapper,
        secrets.clone(),
        store.clone(),
    )
    .with_clock(clock.clone());
    rt_crash.register_connector(connector.clone())?;
    rt_crash.bind_connection(ConnectionBinding::new(tenant_a.clone(), "gmail"))?;
    assert!(rt_crash.sync_once(tenant_a).await.is_err());
    assert!(store.get_cursor(tenant_a).await?.is_none());
    assert_eq!(store.count_events(tenant_a).await?, 2);

    let mut rt = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("pod-1"),
        store.clone(),
        secrets,
        store.clone(),
    )
    .with_clock(clock.clone());
    rt.register_connector(connector.clone())?;
    rt.bind_connection(ConnectionBinding::new(tenant_a.clone(), "gmail"))?;
    rt.bind_connection(ConnectionBinding::new(tenant_b.clone(), "gmail"))?;

    let recovered = rt.handle_hint(&PushHint::new(tenant_a.clone(), t0)).await?;
    assert_eq!(
        recovered,
        SyncOutcome::Synced {
            emitted: 0,
            deduped: 2,
            pages: 1,
            cursor: Some(Cursor::new("hist-2", t0.plus_secs(5))),
        }
    );
    assert_eq!(store.list_events(tenant_a).await?, vec![ev1, ev2]);
    assert_eq!(store.list_events_in_scope(&tenant_a.scope).await?.len(), 2);

    connector.push_error(tenant_b, ConnectorError::rate_limited(20, "429"));
    assert!(matches!(
        rt.sync_once(tenant_b).await?,
        SyncOutcome::Failed { health, .. } if health.status == HealthStatus::Warn
    ));
    assert!(matches!(
        rt.sync_once(tenant_b).await?,
        SyncOutcome::Deferred { .. }
    ));
    clock.advance_secs(20);
    assert!(matches!(
        rt.sync_once(tenant_b).await?,
        SyncOutcome::Synced { .. }
    ));
    Ok(())
}

async fn assert_leases_and_lifecycle(
    store: &Arc<PostgresStore>,
    tenant_a: &TenantKey,
    t0: Timestamp,
) -> Result<(), Box<dyn std::error::Error>> {
    let (r1, r2, r3, r4, r5) = tokio::join!(
        store.acquire_lease(tenant_a, "w-1", t0, 30),
        store.acquire_lease(tenant_a, "w-2", t0, 30),
        store.acquire_lease(tenant_a, "w-3", t0, 30),
        store.acquire_lease(tenant_a, "w-4", t0, 30),
        store.acquire_lease(tenant_a, "w-5", t0, 30),
    );
    let winners: Vec<Lease> = [r1?, r2?, r3?, r4?, r5?].into_iter().flatten().collect();
    assert_eq!(winners.len(), 1);
    let lease1 = winners[0].clone();

    let lease2 = store
        .acquire_lease(tenant_a, "w-next", t0.plus_secs(31), 30)
        .await?
        .expect("takeover lease granted");
    assert!(lease2.fencing_token > lease1.fencing_token);
    let stale_put = store
        .put_cursor_fenced(tenant_a, &lease1, &Cursor::new("stale", t0.plus_secs(32)))
        .await;
    assert!(matches!(stale_put, Err(StoreError::LeaseLost { .. })));
    store
        .put_cursor_fenced(tenant_a, &lease2, &Cursor::new("hist-3", t0.plus_secs(32)))
        .await?;
    store.release_lease(&lease2).await?;

    let watch = WatchState::new("sub-pg", t0.plus_secs(3600), t0)
        .with_resource_id("topics/mail")
        .with_metadata("historyId", json!("88"));
    store.put_watch(tenant_a, &watch).await?;
    assert_eq!(store.get_watch(tenant_a).await?, Some(watch));
    store.delete_watch(tenant_a).await?;
    assert!(store.get_watch(tenant_a).await?.is_none());

    let receipt = ActionReceipt::new(Some("msg-99".to_owned()), t0);
    store
        .put_action_receipt(tenant_a, "idem-pg-1", &receipt)
        .await?;
    assert_eq!(
        store.get_action_receipt(tenant_a, "idem-pg-1").await?,
        Some(receipt)
    );

    let meta = ConnectionMeta::new(tenant_a.clone(), "gmail", t0)
        .with_owner_id("u-1")
        .with_account_label("ops@northwind.example");
    store.put_connection_meta(&meta).await?;
    assert_eq!(
        store.get_connection_meta(tenant_a).await?,
        Some(meta.clone())
    );
    assert_eq!(store.list_connections(&tenant_a.scope).await?, vec![meta]);

    // Lifecycle: pause, snooze, scope, resume (row-locked read-modify-write).
    store
        .pause_connection(tenant_a, Some("u-1"), t0.plus_secs(1))
        .await?;
    store
        .snooze_connection(tenant_a, Some(t0.plus_secs(900)), t0.plus_secs(2))
        .await?;
    let scope = json!({ "labels": ["INBOX"] });
    let updated = store
        .set_connection_scope(tenant_a, Some(&scope), t0.plus_secs(3))
        .await?;
    assert!(updated.is_paused());
    assert_eq!(store.get_connection_meta(tenant_a).await?, Some(updated));
    let resumed = store.resume_connection(tenant_a, t0.plus_secs(4)).await?;
    assert!(!resumed.is_sync_suspended_at(t0.plus_secs(4)));
    assert_eq!(resumed.scope, Some(scope));
    let missing = TenantKey::new("org_missing", "none");
    assert!(matches!(
        store.pause_connection(&missing, None, t0).await,
        Err(StoreError::ConnectionNotFound(_))
    ));
    Ok(())
}

async fn assert_oauth_token_store(
    store: &Arc<PostgresStore>,
    tenant_a: &TenantKey,
    t0: Timestamp,
) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = LocalAesGcmCipher::from_key([0x55_u8; 32]);
    let sealed_access: SealedEnvelope = {
        use opensecond_connector_oauth::SecretCipher;
        cipher.seal(&tenant_a.to_string(), b"pg-access").await?
    };
    let rec = StoredOAuthRecord {
        tenant: tenant_a.clone(),
        provider_id: "google".to_owned(),
        access_token: sealed_access,
        refresh_token: None,
        scopes: vec!["gmail.readonly".to_owned()],
        expires_at_utc: t0.plus_secs(3600),
        reauth_required: false,
        updated_at_utc: t0,
    };
    store.put_record(&rec).await?;
    assert_eq!(store.get_record(tenant_a).await?, Some(rec));

    let (o1, o2, o3) = tokio::join!(
        store.acquire_refresh_lock(tenant_a, "pod-1", t0, 20),
        store.acquire_refresh_lock(tenant_a, "pod-2", t0, 20),
        store.acquire_refresh_lock(tenant_a, "pod-3", t0, 20),
    );
    let oauth_locks: Vec<_> = [o1?, o2?, o3?].into_iter().flatten().collect();
    assert_eq!(oauth_locks.len(), 1);
    store.release_refresh_lock(&oauth_locks[0]).await?;
    store
        .mark_reauth_required(tenant_a, true, t0.plus_secs(5))
        .await?;
    assert!(
        store
            .get_record(tenant_a)
            .await?
            .expect("record")
            .reauth_required
    );
    store.delete_record(tenant_a).await?;
    assert!(store.get_record(tenant_a).await?.is_none());
    Ok(())
}
