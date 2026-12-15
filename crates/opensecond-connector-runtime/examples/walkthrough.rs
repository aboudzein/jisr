//! Multi-tenant hybrid push/pull ingestion simulation across six operational scenarios.
//!
//! Run with:
//! ```bash
//! cargo run -p opensecond-connector-runtime --example walkthrough
//! ```
//!
//! What to watch in the output:
//! 1. **Push-hint immediate pull** (`owner:gmail-primary`): an untrusted `PushHint`
//!    wakes the runtime and pulls canonical `SignalEvent` items incrementally.
//! 2. **Cursor fallback after disconnect** (`org_northwind:slack-ops`): multi-page
//!    catch-up via `SyncBatch::has_more`, renewing the worker lease between pages.
//! 3. **Duplicate delivery filtered** (`org_northwind:slack-ops`): overlapping replay
//!    from the upstream yields `emitted: 1, deduped: 1` with zero duplicate sink rows.
//! 4. **Replica lease contention & expiry takeover**: `replica-b` yields `LeaseBusy`
//!    while `replica-a` holds an active lease, then takes over with a strictly higher
//!    `fencing_token` once the lease expires.
//! 5. **Crash-before-cursor recovery**: injecting a crash right before `put_cursor`
//!    proves commit-after-persist safety—replaying from the stale cursor produces
//!    `emitted: 0, deduped: 2` and leaves the sink free of duplicates.
//! 6. **429 `Retry-After` backoff & `AuthExpired` quarantine**: `429` defers retries
//!    until the cooldown expires (`Deferred`), while `AuthExpired` transitions cleanly
//!    to `Down` without polling upstream until `check_now` succeeds.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use opensecond_connector_core::{
    AuthFlow, BoxFuture, Capabilities, ConnectionHealth, ConnectorError, ConnectorManifest, Cursor,
    ExternalIdentity, HealthStatus, Lease, PushHint, SecretStore, SignalEvent, SignalKind,
    StateStore, StoreError, SyncBatch, TenantKey, Timestamp,
};
use opensecond_connector_runtime::{
    Clock, ConnectionBinding, ConnectorRuntime, InMemoryEventSink, InMemorySecretStore,
    InMemoryStateStore, ManualClock, MockConnector, RuntimeConfig, SyncOutcome,
};

struct CrashBeforeCursorStore {
    inner: Arc<InMemoryStateStore>,
    fail_next_put_cursor: AtomicBool,
}

impl CrashBeforeCursorStore {
    fn new(inner: Arc<InMemoryStateStore>) -> Self {
        Self {
            inner,
            fail_next_put_cursor: AtomicBool::new(true),
        }
    }
}

impl StateStore for CrashBeforeCursorStore {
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
        if self.fail_next_put_cursor.swap(false, Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(StoreError::Backend(
                "simulated crash before cursor commit".to_owned(),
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

struct SimEnv {
    clock: Arc<ManualClock>,
    state: Arc<InMemoryStateStore>,
    secrets: Arc<InMemorySecretStore>,
    sink: Arc<InMemoryEventSink>,
    gmail: Arc<MockConnector>,
    slack: Arc<MockConnector>,
    runtime: ConnectorRuntime<InMemoryStateStore, InMemorySecretStore, InMemoryEventSink>,
    gmail_tenant: TenantKey,
    slack_tenant: TenantKey,
    crash_tenant: TenantKey,
    acme_tenant: TenantKey,
}

fn msg(
    tenant: &TenantKey,
    source: &str,
    account: &str,
    external_id: &str,
    ts: Timestamp,
    body: &str,
) -> SignalEvent {
    SignalEvent::new(
        tenant.clone(),
        source,
        account,
        external_id,
        ts,
        ts,
        SignalKind::Message,
        body,
    )
}

async fn setup_environment(t0: Timestamp) -> Result<SimEnv, Box<dyn Error>> {
    let clock = Arc::new(ManualClock::new(t0));
    let state = Arc::new(InMemoryStateStore::new());
    let secrets = Arc::new(InMemorySecretStore::new());
    let sink = Arc::new(InMemoryEventSink::new());

    let gmail_tenant = TenantKey::owner("gmail-primary");
    let slack_tenant = TenantKey::new("org_northwind", "slack-ops");
    let crash_tenant = TenantKey::new("org_northwind", "gmail-crash-test");
    let acme_tenant = TenantKey::new("org_acme", "gmail-support");

    let gmail_manifest = ConnectorManifest::new(
        "gmail",
        "Gmail",
        "Incremental Gmail History API connector",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities::read_watch())
    .with_setup_step("Authorize read-only Gmail access");

    let slack_manifest = ConnectorManifest::new(
        "slack",
        "Slack",
        "Workspace conversations & threads connector",
        AuthFlow::OAuth2Pkce,
    )
    .with_capabilities(Capabilities::read_watch())
    .with_setup_step("Install Slack app and grant channels:history");

    let gmail = Arc::new(MockConnector::new(gmail_manifest));
    let slack = Arc::new(MockConnector::new(slack_manifest));

    let mut runtime = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("replica-a"),
        state.clone(),
        secrets.clone(),
        sink.clone(),
    )
    .with_clock(clock.clone());

    runtime.register_connector(gmail.clone())?;
    runtime.register_connector(slack.clone())?;
    runtime.bind_connection(ConnectionBinding::new(gmail_tenant.clone(), "gmail"))?;
    runtime.bind_connection(ConnectionBinding::new(slack_tenant.clone(), "slack"))?;
    runtime.bind_connection(ConnectionBinding::new(crash_tenant.clone(), "gmail"))?;
    runtime.bind_connection(ConnectionBinding::new(acme_tenant.clone(), "gmail"))?;

    secrets
        .put_secret(&gmail_tenant, "access_token", "tok-owner")
        .await?;
    secrets
        .put_secret(&slack_tenant, "access_token", "tok-northwind")
        .await?;
    secrets
        .put_secret(&acme_tenant, "access_token", "tok-acme-expired")
        .await?;

    Ok(SimEnv {
        clock,
        state,
        secrets,
        sink,
        gmail,
        slack,
        runtime,
        gmail_tenant,
        slack_tenant,
        crash_tenant,
        acme_tenant,
    })
}

async fn scenario_1_push_hint(env: &SimEnv) -> Result<(), Box<dyn Error>> {
    let t0 = env.clock.now();
    env.gmail.push_batch(
        &env.gmail_tenant,
        SyncBatch::new(
            vec![
                msg(
                    &env.gmail_tenant,
                    "gmail",
                    "owner@example.com",
                    "gm-100",
                    t0,
                    "Weekly architecture sync notes",
                ),
                msg(
                    &env.gmail_tenant,
                    "gmail",
                    "owner@example.com",
                    "gm-101",
                    t0.plus_secs(12),
                    "Signed lease verification checklist",
                ),
            ],
            Some(Cursor::new("hist-500", t0)),
            false,
        ),
    );

    let hint = PushHint::new(env.gmail_tenant.clone(), t0).with_hint_token("hist-500");
    let out = env.runtime.handle_hint(&hint).await?;
    println!("[1] Push-hint immediate pull ({}):", env.gmail_tenant);
    println!("    outcome = {out:?}");
    println!(
        "    committed cursor = {:?}, sink events = {}\n",
        env.state
            .cursor_snapshot(&env.gmail_tenant)
            .map(|c| c.token),
        env.sink.events_for_tenant(&env.gmail_tenant).len()
    );
    Ok(())
}

async fn scenario_2_and_3_fallback_and_dedupe(env: &SimEnv) -> Result<(), Box<dyn Error>> {
    let t1 = env.clock.advance_secs(90);
    env.slack.push_batch(
        &env.slack_tenant,
        SyncBatch::new(
            vec![msg(
                &env.slack_tenant,
                "slack",
                "T_NORTHWIND",
                "sl-1",
                t1,
                "Webhook socket dropped during deploy",
            )],
            Some(Cursor::new("sl-cur-1", t1)),
            true,
        ),
    );
    env.slack.push_batch(
        &env.slack_tenant,
        SyncBatch::new(
            vec![msg(
                &env.slack_tenant,
                "slack",
                "T_NORTHWIND",
                "sl-2",
                t1.plus_secs(5),
                "Backfill page 2 caught up seamlessly",
            )],
            Some(Cursor::new("sl-cur-2", t1.plus_secs(5))),
            false,
        ),
    );

    let out2 = env.runtime.sync_once(&env.slack_tenant).await?;
    println!(
        "[2] Cursor fallback multi-page pull ({}):",
        env.slack_tenant
    );
    println!("    outcome = {out2:?}");
    println!(
        "    observed pull cursors = {:?}\n",
        env.slack.observed_cursors(&env.slack_tenant)
    );

    let t2 = env.clock.advance_secs(30);
    env.slack.push_batch(
        &env.slack_tenant,
        SyncBatch::new(
            vec![
                msg(
                    &env.slack_tenant,
                    "slack",
                    "T_NORTHWIND",
                    "sl-2",
                    t1.plus_secs(5),
                    "Duplicate replay from overlapping window",
                ),
                msg(
                    &env.slack_tenant,
                    "slack",
                    "T_NORTHWIND",
                    "sl-3",
                    t2,
                    "Fresh message after overlap",
                ),
            ],
            Some(Cursor::new("sl-cur-3", t2)),
            false,
        ),
    );

    let out3 = env.runtime.sync_once(&env.slack_tenant).await?;
    println!(
        "[3] Overlapping replay deduplication ({}):",
        env.slack_tenant
    );
    println!("    outcome = {out3:?}");
    println!(
        "    sink count = {} (dedupe table = {})\n",
        env.sink.events_for_tenant(&env.slack_tenant).len(),
        env.state.seen_count(&env.slack_tenant)
    );
    Ok(())
}

async fn scenario_4_lease_contention(env: &SimEnv) -> Result<(), Box<dyn Error>> {
    let t2 = env.clock.now();
    let lease_a = env
        .state
        .acquire_lease(&env.gmail_tenant, "replica-a", t2, 30)
        .await?
        .expect("replica-a acquires lease");

    let mut replica_b = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("replica-b"),
        env.state.clone(),
        env.secrets.clone(),
        env.sink.clone(),
    )
    .with_clock(env.clock.clone());
    replica_b.register_connector(env.gmail.clone())?;
    replica_b.bind_connection(ConnectionBinding::new(env.gmail_tenant.clone(), "gmail"))?;

    let busy = replica_b.sync_once(&env.gmail_tenant).await?;
    println!("[4] Replica lease contention ({}):", env.gmail_tenant);
    println!(
        "    while replica-a holds fencing_token={}, replica-b sees -> {busy:?}",
        lease_a.fencing_token
    );

    let t3 = env.clock.advance_secs(31);
    let lease_b = env
        .state
        .acquire_lease(&env.gmail_tenant, "replica-b", t3, 30)
        .await?
        .expect("replica-b takes over expired lease");
    let stale_renew = env.state.renew_lease(&lease_a, t3, 30).await;
    env.state.release_lease(&lease_b).await?;
    println!(
        "    after TTL expiry, replica-b acquires fencing_token={}, stale renew -> {:?}\n",
        lease_b.fencing_token,
        stale_renew.expect_err("stale lease must be fenced")
    );
    Ok(())
}

async fn scenario_5_crash_recovery(env: &SimEnv) -> Result<(), Box<dyn Error>> {
    let t3 = env.clock.now();
    let crash_store = Arc::new(CrashBeforeCursorStore::new(env.state.clone()));
    let mut crash_rt = ConnectorRuntime::new(
        RuntimeConfig::with_worker_id("crash-worker"),
        crash_store,
        env.secrets.clone(),
        env.sink.clone(),
    )
    .with_clock(env.clock.clone());
    crash_rt.register_connector(env.gmail.clone())?;
    crash_rt.bind_connection(ConnectionBinding::new(env.crash_tenant.clone(), "gmail"))?;

    let replay_batch = SyncBatch::new(
        vec![
            msg(
                &env.crash_tenant,
                "gmail",
                "ops@northwind.example",
                "cr-1",
                t3,
                "Invoice #401 received",
            ),
            msg(
                &env.crash_tenant,
                "gmail",
                "ops@northwind.example",
                "cr-2",
                t3.plus_secs(2),
                "Invoice #402 received",
            ),
        ],
        Some(Cursor::new("hist-crash-2", t3.plus_secs(2))),
        false,
    );
    env.gmail
        .push_batch(&env.crash_tenant, replay_batch.clone());
    env.gmail.push_batch(&env.crash_tenant, replay_batch);

    let crashed = crash_rt.sync_once(&env.crash_tenant).await;
    let cursor_after_crash = env.state.cursor_snapshot(&env.crash_tenant);
    let sink_after_crash = env.sink.events_for_tenant(&env.crash_tenant).len();
    let recovered = crash_rt.sync_once(&env.crash_tenant).await?;
    let cursor_after_recovery = env.state.cursor_snapshot(&env.crash_tenant);
    let sink_after_recovery = env.sink.events_for_tenant(&env.crash_tenant).len();

    println!("[5] Crash-before-cursor recovery ({}):", env.crash_tenant);
    println!(
        "    attempt 1 error = {:?}, cursor = {:?}, sink_count = {sink_after_crash}",
        crashed.expect_err("simulated crash"),
        cursor_after_crash
    );
    println!(
        "    attempt 2 outcome = {recovered:?}, cursor = {:?}, sink_count = {sink_after_recovery}\n",
        cursor_after_recovery.map(|c| c.token)
    );
    Ok(())
}

async fn scenario_6_rate_limit_and_auth_quarantine(env: &SimEnv) -> Result<(), Box<dyn Error>> {
    env.gmail.push_error(
        &env.gmail_tenant,
        ConnectorError::rate_limited(45, "429 upstream quota exhausted"),
    );
    let rate_limited = env.runtime.sync_once(&env.gmail_tenant).await?;
    let deferred_429 = env.runtime.sync_once(&env.gmail_tenant).await?;
    env.clock.advance_secs(46);
    env.gmail.push_batch(
        &env.gmail_tenant,
        SyncBatch::new(
            vec![msg(
                &env.gmail_tenant,
                "gmail",
                "owner@example.com",
                "gm-102",
                env.clock.now(),
                "Recovered after 45s Retry-After",
            )],
            Some(Cursor::new("hist-501", env.clock.now())),
            false,
        ),
    );
    let recovered_429 = env.runtime.sync_once(&env.gmail_tenant).await?;

    env.gmail.push_error(
        &env.acme_tenant,
        ConnectorError::auth_expired("oauth refresh token revoked"),
    );
    let down_outcome = env.runtime.sync_once(&env.acme_tenant).await?;
    let pulls_before_skip = env.gmail.pull_count(&env.acme_tenant);
    let deferred_down = env.runtime.sync_once(&env.acme_tenant).await?;
    let pulls_after_skip = env.gmail.pull_count(&env.acme_tenant);

    env.gmail.set_health_result(&env.acme_tenant, Ok(()));
    let probed = env.runtime.check_now(&env.acme_tenant).await?;

    println!("[6] 429 Retry-After & AuthExpired quarantine:");
    println!("    429 failure       -> {rate_limited:?}");
    println!("    immediate re-sync -> {deferred_429:?}");
    println!("    after +46s        -> {recovered_429:?}");
    println!(
        "    {} AuthExpired -> {:?}, pulls during Down deferral: {pulls_before_skip} -> {pulls_after_skip}",
        env.acme_tenant,
        match down_outcome {
            SyncOutcome::Failed { health, .. } => format!("{:?}", health.status),
            other => format!("{other:?}"),
        }
    );
    println!("    deferred while Down -> {deferred_down:?}");
    println!("    after re-auth check_now -> {:?}\n", probed.status);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    println!("==========================================================================");
    println!(" OpenSecond Connectors — Hybrid Push/Pull Multi-Tenant Ingestion Walkthrough");
    println!("==========================================================================\n");

    let env = setup_environment(Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0)).await?;
    scenario_1_push_hint(&env).await?;
    scenario_2_and_3_fallback_and_dedupe(&env).await?;
    scenario_4_lease_contention(&env).await?;
    scenario_5_crash_recovery(&env).await?;
    scenario_6_rate_limit_and_auth_quarantine(&env).await?;

    println!("--------------------------------------------------------------------------");
    println!(" Tenant Summary");
    println!("--------------------------------------------------------------------------");
    for tenant in [
        &env.gmail_tenant,
        &env.slack_tenant,
        &env.crash_tenant,
        &env.acme_tenant,
    ] {
        let h = env.runtime.health(tenant).await?;
        let cursor = env
            .state
            .cursor_snapshot(tenant)
            .map_or_else(|| "<none>".to_owned(), |c| c.token);
        let events = env.sink.events_for_tenant(tenant).len();
        let tenant_label = tenant.to_string();
        assert_ne!(h.status, HealthStatus::Off);
        println!(
            "  {tenant_label:<32} health={:<4?} cursor={:<14} sink_events={events}",
            h.status, cursor
        );
    }
    println!(
        "  Total unique events across all tenants: {}",
        env.sink.len()
    );

    Ok(())
}
