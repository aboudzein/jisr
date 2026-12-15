//! Comprehensive async behavioral tests for `opensecond-connector-runtime`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opensecond_connector_core::{
    ActionReceipt, ActionRequest, AuthFlow, BoxFuture, ConnectionHealth, ConnectorError,
    ConnectorManifest, Cursor, EventSink, ExternalIdentity, HealthStatus, Lease, PushHint,
    SignalEvent, SignalKind, SinkError, StateStore, StoreError, SyncBatch, TenantKey, Timestamp,
    WatchState,
};
use opensecond_connector_runtime::{
    ActionDispatcher, ActionOutcome, BackoffPolicy, ConnectionBinding, ConnectorRuntime,
    FanOutEventSink, InMemoryEventSink, InMemorySecretStore, InMemoryStateStore, ManualClock,
    MockActionConnector, MockConnector, MockWatchConnector, RuntimeConfig, RuntimeError,
    SyncOutcome, WatchOutcome, compute_retry_delay,
};
use serde_json::json;
use tokio::sync::{mpsc, watch};

fn test_manifest(id: &str) -> ConnectorManifest {
    ConnectorManifest::new(id, id, "Test connector", AuthFlow::OAuth2Pkce)
}

fn event(tenant: &TenantKey, ext_id: &str, ts: Timestamp, body: &str) -> SignalEvent {
    SignalEvent::new(
        tenant.clone(),
        "gmail",
        "acct@example.com",
        ext_id,
        ts,
        ts,
        SignalKind::Message,
        body,
    )
}

#[test]
fn backoff_computation_covers_all_retry_directives() {
    let policy = BackoffPolicy {
        base_delay_secs: 2,
        max_delay_secs: 20,
        max_retry_after_secs: 120,
    };

    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::RateLimited {
                retry_after_secs: 45
            },
            1
        ),
        Some(45)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::RateLimited {
                retry_after_secs: 999
            },
            1
        ),
        Some(120)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::Transient,
            1
        ),
        Some(2)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::Transient,
            2
        ),
        Some(4)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::Transient,
            3
        ),
        Some(8)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::Transient,
            6
        ),
        Some(20)
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::AuthExpired,
            1
        ),
        None
    );
    assert_eq!(
        compute_retry_delay(
            &policy,
            &opensecond_connector_core::RetryDirective::Fatal,
            1
        ),
        None
    );
}

#[tokio::test]
async fn push_hint_and_paginated_cursor_dedup() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let tenant = TenantKey::new("org_northwind", "gmail-1");
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![event(&tenant, "m1", t0, "page 1")],
            Some(Cursor::new("c1", t0)),
            true,
        ),
    );
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![
                // Duplicate within overlapping page 2 + one fresh event
                event(&tenant, "m1", t0, "duplicate m1"),
                event(&tenant, "m2", t0.plus_secs(1), "page 2"),
            ],
            Some(Cursor::new("c2", t0.plus_secs(1))),
            false,
        ),
    );

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::default(),
        state.clone(),
        secrets,
        sink.clone(),
    )
    .with_clock(clock);
    runtime
        .register_connector(connector.clone())
        .expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let outcome = runtime
        .handle_hint(&PushHint::new(tenant.clone(), t0))
        .await
        .expect("handle_hint");

    assert_eq!(
        outcome,
        SyncOutcome::Synced {
            emitted: 2,
            deduped: 1,
            pages: 2,
            cursor: Some(Cursor::new("c2", t0.plus_secs(1))),
        }
    );
    assert_eq!(sink.events_for_tenant(&tenant).len(), 2);
    assert_eq!(
        connector.observed_cursors(&tenant),
        vec![None, Some("c1".to_owned())]
    );
}

struct FailingCursorState {
    inner: Arc<InMemoryStateStore>,
    fail_cursor: AtomicBool,
}

impl StateStore for FailingCursorState {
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
                "disk glitch".to_owned(),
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

#[tokio::test]
async fn crash_before_cursor_and_sink_failure_preserve_safety() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
    let backing = Arc::new(InMemoryStateStore::new());
    let state = Arc::new(FailingCursorState {
        inner: backing.clone(),
        fail_cursor: AtomicBool::new(true),
    });
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let tenant = TenantKey::owner("gmail-crash");
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));
    let batch = SyncBatch::new(
        vec![
            event(&tenant, "m1", t0, "one"),
            event(&tenant, "m2", t0, "two"),
        ],
        Some(Cursor::new("cur-1", t0)),
        false,
    );
    connector.push_batch(&tenant, batch.clone());
    connector.push_batch(&tenant, batch);

    let mut runtime = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink.clone())
        .with_clock(Arc::new(ManualClock::new(t0)));
    runtime.register_connector(connector).expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let err = runtime.sync_once(&tenant).await.expect_err("must fail");
    assert!(matches!(err, RuntimeError::Store(StoreError::Backend(_))));
    // Lease MUST be released even when put_cursor failed.
    assert!(backing.active_lease(&tenant).is_none());
    // Cursor MUST NOT have advanced.
    assert!(backing.cursor_snapshot(&tenant).is_none());
    assert_eq!(sink.len(), 2);

    // Replay recovers cleanly with zero duplicate emissions.
    let recovered = runtime.sync_once(&tenant).await.expect("recover");
    assert_eq!(
        recovered,
        SyncOutcome::Synced {
            emitted: 0,
            deduped: 2,
            pages: 1,
            cursor: Some(Cursor::new("cur-1", t0)),
        }
    );
    assert_eq!(sink.len(), 2);
    assert_eq!(
        backing.cursor_snapshot(&tenant).map(|c| c.token),
        Some("cur-1".to_owned())
    );
}

#[tokio::test]
async fn sink_failure_prevents_mark_seen_and_cursor_advance() {
    struct FailingSink;
    impl EventSink for FailingSink {
        fn emit_batch<'a>(
            &'a self,
            _events: &'a [SignalEvent],
        ) -> BoxFuture<'a, Result<(), SinkError>> {
            Box::pin(std::future::ready(Err(SinkError::Backend(
                "downstream unavailable".to_owned(),
            ))))
        }
    }

    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 11, 0, 0);
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(FailingSink);
    let tenant = TenantKey::owner("gmail");
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![event(&tenant, "m1", t0, "payload")],
            Some(Cursor::new("cur-1", t0)),
            false,
        ),
    );

    let mut runtime = ConnectorRuntime::new(RuntimeConfig::default(), state.clone(), secrets, sink)
        .with_clock(Arc::new(ManualClock::new(t0)));
    runtime.register_connector(connector).expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let err = runtime.sync_once(&tenant).await.expect_err("sink failed");
    assert!(matches!(err, RuntimeError::Sink(SinkError::Backend(_))));
    assert!(state.cursor_snapshot(&tenant).is_none());
    assert_eq!(state.seen_count(&tenant), 0);
    assert!(state.active_lease(&tenant).is_none());
}

#[tokio::test]
async fn rate_limit_auth_expired_disabled_and_cross_tenant_rejection() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 12, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let t_a = TenantKey::new("org_alpha", "gmail");
    let t_b = TenantKey::new("org_beta", "gmail");
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));

    let mut runtime = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink)
        .with_clock(clock.clone());
    runtime
        .register_connector(connector.clone())
        .expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(t_a.clone(), "gmail"))
        .expect("bind A");
    runtime
        .bind_connection(ConnectionBinding::new(t_b.clone(), "gmail"))
        .expect("bind B");

    // 1. 429 rate-limit deferral
    connector.push_error(&t_a, ConnectorError::rate_limited(30, "429"));
    assert!(matches!(
        runtime.sync_once(&t_a).await.expect("429"),
        SyncOutcome::Failed { .. }
    ));
    assert!(matches!(
        runtime.sync_once(&t_a).await.expect("deferred"),
        SyncOutcome::Deferred { .. }
    ));
    assert_eq!(connector.pull_count(&t_a), 1);

    clock.advance_secs(30);
    assert!(matches!(
        runtime.sync_once(&t_a).await.expect("recovered"),
        SyncOutcome::Synced { .. }
    ));
    assert_eq!(connector.pull_count(&t_a), 2);

    // 2. AuthExpired -> Down -> check_now recovery
    connector.push_error(&t_a, ConnectorError::auth_expired("expired"));
    assert!(matches!(
        runtime.sync_once(&t_a).await.expect("auth expired"),
        SyncOutcome::Failed { health, .. } if health.status == HealthStatus::Down
    ));
    assert!(matches!(
        runtime.sync_once(&t_a).await.expect("deferred down"),
        SyncOutcome::Deferred { .. }
    ));
    connector.set_health_result(&t_a, Ok(()));
    let checked = runtime.check_now(&t_a).await.expect("check_now");
    assert_eq!(checked.status, HealthStatus::Ok);

    // 3. Disabled toggle -> Off -> Disabled -> re-enable
    runtime
        .set_connection_enabled(&t_a, false)
        .await
        .expect("disable");
    assert_eq!(
        runtime.health(&t_a).await.expect("health").status,
        HealthStatus::Off
    );
    assert_eq!(
        runtime.sync_once(&t_a).await.expect("disabled"),
        SyncOutcome::Disabled
    );
    runtime
        .set_connection_enabled(&t_a, true)
        .await
        .expect("enable");
    assert_eq!(
        runtime.health(&t_a).await.expect("health").status,
        HealthStatus::Ok
    );

    // 4. Spoofed cross-tenant event rejected
    connector.push_batch(
        &t_b,
        SyncBatch::new(vec![event(&t_a, "spoof", t0, "wrong tenant")], None, false),
    );
    let mismatch = runtime
        .sync_once(&t_b)
        .await
        .expect_err("must reject mismatch");
    assert!(matches!(mismatch, RuntimeError::TenantMismatch { .. }));
}

#[tokio::test]
async fn run_loop_handles_push_hints_adaptive_polls_and_clean_shutdown() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 14, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let tenant = TenantKey::owner("gmail-loop");
    let connector = Arc::new(MockConnector::new(test_manifest("gmail")));
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![event(&tenant, "hint-1", t0, "arrived via push hint")],
            Some(Cursor::new("c1", t0)),
            false,
        ),
    );
    connector.push_batch(
        &tenant,
        SyncBatch::new(
            vec![event(
                &tenant,
                "poll-1",
                t0.plus_secs(10),
                "arrived via fallback poll",
            )],
            Some(Cursor::new("c2", t0.plus_secs(10))),
            false,
        ),
    );

    let config = RuntimeConfig {
        worker_id: "loop-worker".to_owned(),
        poll_interval_secs: 10,
        idle_poll_interval_secs: 60,
        empty_polls_before_idle: 1,
        tick_interval_ms: 10,
        ..RuntimeConfig::default()
    };
    let mut runtime =
        ConnectorRuntime::new(config, state, secrets, sink.clone()).with_clock(clock.clone());
    runtime
        .register_connector(connector.clone())
        .expect("register");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))
        .expect("bind");

    let runtime = Arc::new(runtime);
    let (hint_tx, hint_rx) = mpsc::channel(8);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let runner = {
        let rt = runtime.clone();
        tokio::spawn(async move { rt.run(hint_rx, shutdown_rx).await })
    };

    // Deliver a push hint immediately
    hint_tx
        .send(PushHint::new(tenant.clone(), t0))
        .await
        .expect("send hint");

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(sink.len(), 1);

    // Advance clock past poll_interval_secs (10s) to trigger fallback poll
    clock.advance_secs(11);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(sink.len(), 2);

    // Advance clock 11s again -> next poll returns empty and shifts to idle (60s)
    clock.advance_secs(11);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let pulls_after_empty = connector.pull_count(&tenant);
    assert_eq!(pulls_after_empty, 3);

    // Advancing only 20s must NOT trigger idle poll (requires 60s)
    clock.advance_secs(20);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(connector.pull_count(&tenant), 3);

    shutdown_tx.send(true).expect("shutdown");
    let summary = runner.await.expect("join").expect("run exit ok");
    assert_eq!(summary.hints_processed, 1);
    assert_eq!(summary.events_emitted, 2);
    assert!(summary.polls_executed >= 2);
}

#[tokio::test]
async fn fenced_cursor_rejects_stale_or_missing_leases() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 15, 0, 0);
    let state = InMemoryStateStore::new();
    let tenant = TenantKey::owner("gmail-fenced");

    let lease1 = state
        .acquire_lease(&tenant, "worker-a", t0, 30)
        .await
        .expect("acquire 1")
        .expect("granted");
    state
        .put_cursor_fenced(&tenant, &lease1, &Cursor::new("c1", t0))
        .await
        .expect("valid lease writes cursor");

    // Take over after expiry -> lease2 has higher fencing_token
    let lease2 = state
        .acquire_lease(&tenant, "worker-b", t0.plus_secs(31), 30)
        .await
        .expect("acquire 2")
        .expect("granted 2");
    assert!(lease2.fencing_token > lease1.fencing_token);

    let err = state
        .put_cursor_fenced(&tenant, &lease1, &Cursor::new("stale", t0.plus_secs(32)))
        .await
        .expect_err("stale lease must be rejected");
    assert!(matches!(
        err,
        StoreError::LeaseLost {
            expected_token,
            ..
        } if expected_token == lease1.fencing_token
    ));
    assert_eq!(
        state.cursor_snapshot(&tenant).map(|c| c.token),
        Some("c1".to_owned())
    );
}

#[tokio::test]
async fn watch_lifecycle_ensures_renews_in_run_loop_and_stops() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 16, 0, 0);
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let tenant = TenantKey::new("org_northwind", "gmail-watch");
    let ingest = Arc::new(MockConnector::new(test_manifest("gmail")));
    let watch = Arc::new(MockWatchConnector::new(test_manifest("gmail")));
    watch.push_result(
        &tenant,
        Ok(WatchState::new("w-1", t0.plus_secs(200), t0).with_resource_id("topics/mail")),
    );
    watch.push_result(
        &tenant,
        Ok(
            WatchState::new("w-2", t0.plus_secs(1000), t0.plus_secs(150))
                .with_resource_id("topics/mail"),
        ),
    );

    let config = RuntimeConfig {
        worker_id: "watch-worker".to_owned(),
        poll_interval_secs: 9999,
        idle_poll_interval_secs: 9999,
        watch_renew_lead_secs: 60,
        watch_check_interval_secs: 50,
        tick_interval_ms: 10,
        ..RuntimeConfig::default()
    };
    let mut runtime =
        ConnectorRuntime::new(config, state.clone(), secrets, sink).with_clock(clock.clone());
    runtime.register_connector(ingest).expect("register ingest");
    runtime
        .register_watch_connector(watch.clone())
        .expect("register watch");
    runtime
        .bind_connection(ConnectionBinding::new(tenant.clone(), "gmail").with_owner_id("u-1"))
        .expect("bind");

    let first = runtime.ensure_watch(&tenant).await.expect("ensure 1");
    assert!(matches!(first, WatchOutcome::Renewed { ref watch } if watch.watch_id == "w-1"));

    // Not yet inside lead window (200 - 60 = 140)
    clock.advance_secs(100);
    let fresh = runtime.ensure_watch(&tenant).await.expect("ensure fresh");
    assert!(matches!(fresh, WatchOutcome::Fresh { ref watch } if watch.watch_id == "w-1"));
    assert_eq!(watch.ensure_count(&tenant), 1);

    // Advance past deadline (150 >= 200 - 60) and let background loop renew w-1 -> w-2
    clock.advance_secs(50);
    let runtime = Arc::new(runtime);
    let (_hint_tx, hint_rx) = mpsc::channel(4);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runner = {
        let rt = runtime.clone();
        tokio::spawn(async move { rt.run(hint_rx, shutdown_rx).await })
    };
    tokio::time::sleep(Duration::from_millis(45)).await;
    shutdown_tx.send(true).expect("shutdown");
    let summary = runner.await.expect("join").expect("run ok");
    assert_eq!(summary.watches_renewed, 1);
    assert_eq!(watch.ensure_count(&tenant), 2);
    assert_eq!(
        state
            .get_watch(&tenant)
            .await
            .expect("get_watch")
            .map(|w| w.watch_id),
        Some("w-2".to_owned())
    );

    runtime.stop_watch(&tenant).await.expect("stop watch");
    assert_eq!(
        watch.stopped_watches(),
        vec![(tenant.clone(), "w-2".to_owned())]
    );
    assert!(state.get_watch(&tenant).await.expect("get_watch").is_none());
}

#[tokio::test]
async fn action_dispatcher_and_runtime_deduplicate_by_idempotency_key() {
    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 17, 0, 0);
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let tenant = TenantKey::new("org_northwind", "gmail-send");
    let action_conn = Arc::new(MockActionConnector::new(test_manifest("gmail")));
    action_conn.push_result(
        &tenant,
        Ok(ActionReceipt::new(Some("sent-101".to_owned()), t0)),
    );

    let mut dispatcher = ActionDispatcher::new(state.clone(), secrets.clone());
    dispatcher
        .register_connector(action_conn.clone())
        .expect("register");

    let req = ActionRequest::new(
        tenant.clone(),
        "email-draft:org_northwind:42",
        "send_message",
        json!({"to": "supplier@example.com"}),
    );

    let first = dispatcher.execute("gmail", &req).await.expect("execute 1");
    assert!(matches!(first, ActionOutcome::Executed { .. }));
    assert_eq!(first.receipt().external_id.as_deref(), Some("sent-101"));

    // Repeat via ConnectorRuntime::execute_action sharing the same StateStore must dedupe
    let mut runtime = ConnectorRuntime::new(RuntimeConfig::default(), state, secrets, sink);
    runtime
        .register_action_connector(action_conn.clone())
        .expect("register action");
    let second = runtime
        .execute_action("gmail", &req)
        .await
        .expect("execute 2");
    assert!(matches!(second, ActionOutcome::Deduplicated { .. }));
    assert_eq!(second.receipt(), first.receipt());
    assert_eq!(action_conn.executed_requests().len(), 1);
}

#[tokio::test]
async fn fan_out_sink_delivers_to_all_sinks_and_stops_on_error() {
    struct FailingSink;
    impl EventSink for FailingSink {
        fn emit_batch<'a>(
            &'a self,
            _events: &'a [SignalEvent],
        ) -> BoxFuture<'a, Result<(), SinkError>> {
            Box::pin(std::future::ready(Err(SinkError::Backend(
                "secondary down".to_owned(),
            ))))
        }
    }

    let t0 = Timestamp::from_ymdhms(2026, 12, 6, 18, 0, 0);
    let tenant = TenantKey::owner("fanout");
    let ev = event(&tenant, "m1", t0, "hello");

    let s1 = Arc::new(InMemoryEventSink::new());
    let s2 = Arc::new(InMemoryEventSink::new());
    let ok_fanout = FanOutEventSink::new(vec![s1.clone()]).with_sink(s2.clone());
    assert_eq!(ok_fanout.len(), 2);
    ok_fanout
        .emit_batch(std::slice::from_ref(&ev))
        .await
        .expect("fanout ok");
    assert_eq!(s1.len(), 1);
    assert_eq!(s2.len(), 1);

    let s3 = Arc::new(InMemoryEventSink::new());
    let failing = FanOutEventSink::new(vec![Arc::new(FailingSink), s3.clone()]);
    let err = failing
        .emit_batch(&[ev])
        .await
        .expect_err("must fail on secondary error");
    assert!(matches!(err, SinkError::Backend(_)));
    assert!(s3.is_empty());
}
