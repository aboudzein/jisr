//! Async hybrid push-hint + cursor-pull ingestion engine ([`JisrRuntime`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use jisr_core::{
    ConnectionHealth, ConnectorError, ConnectorManifest, CoreError, Cursor, EventSink,
    ExternalIdentity, HealthStatus, IngestConnector, Lease, PushHint, SecretStore, SignalEvent,
    SinkError, StateStore, StoreError, SyncBatch, TenantKey, Timestamp,
};
use thiserror::Error;
use tokio::sync::{mpsc, watch};

use crate::backoff::compute_retry_delay;
use crate::clock::{Clock, SystemClock};
use crate::config::{ConnectionBinding, RuntimeConfig};

/// Errors returned by [`JisrRuntime`] orchestration and validation.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Attempted to operate on a tenant connection that has not been bound.
    #[error("unknown tenant connection `{0}`")]
    UnknownConnection(TenantKey),
    /// A bound connection references a connector ID that is not registered.
    #[error("connector `{connector_id}` for tenant `{tenant}` is not registered")]
    UnknownConnector {
        /// Tenant referencing the missing connector.
        tenant: TenantKey,
        /// Missing connector manifest ID.
        connector_id: String,
    },
    /// Connector manifest or emitted event violated core validation invariants.
    #[error("core validation error: {0}")]
    InvalidManifest(#[from] CoreError),
    /// A connector returned an event stamped with a different [`TenantKey`] than requested.
    #[error("tenant mismatch: expected `{expected}`, connector returned `{actual}`")]
    TenantMismatch {
        /// Tenant passed to `pull`.
        expected: TenantKey,
        /// Mismatched tenant stamped on an emitted event.
        actual: TenantKey,
    },
    /// Underlying [`StateStore`] operation failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Underlying [`EventSink`] operation failed.
    #[error(transparent)]
    Sink(#[from] SinkError),
}

/// Result of attempting a single sync turn for one [`TenantKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    /// At least one pull page completed and health transitioned to `Ok`.
    Synced {
        /// Count of unique events newly delivered to [`EventSink`].
        emitted: usize,
        /// Count of duplicate events suppressed before hitting [`EventSink`].
        deduped: usize,
        /// Number of upstream pages pulled during this turn.
        pages: usize,
        /// Durable cursor committed at the end of the turn, if any.
        cursor: Option<Cursor>,
    },
    /// Another worker replica currently holds an unexpired lease for this tenant.
    LeaseBusy,
    /// Connection binding is disabled (`enabled = false`).
    Disabled,
    /// Connection is `Down` or still inside its scheduled `Retry-After` / backoff window.
    Deferred {
        /// Current persisted health snapshot explaining the deferral.
        health: ConnectionHealth,
    },
    /// Connector pull reported a [`ConnectorError`]; health was updated accordingly.
    Failed {
        /// Typed error returned by the connector.
        error: ConnectorError,
        /// Updated persisted health after the failure.
        health: ConnectionHealth,
    },
}

/// Aggregate counters returned when [`JisrRuntime::run`] exits after shutdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunSummary {
    /// Number of [`PushHint`] signals handled via the fast-path wakeup.
    pub hints_processed: usize,
    /// Number of scheduled fallback polls executed across bound tenants.
    pub polls_executed: usize,
    /// Total unique events delivered downstream while running.
    pub events_emitted: usize,
    /// Total duplicate deliveries filtered while running.
    pub events_deduped: usize,
}

#[derive(Debug, Clone, Copy)]
struct PollSchedule {
    empty_streak: u32,
    next_poll_at: Timestamp,
}

/// Orchestrates registered [`IngestConnector`]s over pluggable [`StateStore`],
/// [`SecretStore`], and [`EventSink`] ports.
pub struct JisrRuntime<S, C, K> {
    config: RuntimeConfig,
    state: Arc<S>,
    secrets: Arc<C>,
    sink: Arc<K>,
    clock: Arc<dyn Clock>,
    connectors: BTreeMap<String, Arc<dyn IngestConnector>>,
    bindings: RwLock<BTreeMap<TenantKey, ConnectionBinding>>,
}

impl<S, C, K> fmt::Debug for JisrRuntime<S, C, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let binding_count = self
            .bindings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("JisrRuntime")
            .field("worker_id", &self.config.worker_id)
            .field("connectors", &self.connectors.keys().collect::<Vec<_>>())
            .field("binding_count", &binding_count)
            .finish_non_exhaustive()
    }
}

impl<S, C, K> JisrRuntime<S, C, K>
where
    S: StateStore,
    C: SecretStore,
    K: EventSink,
{
    /// Creates a runtime using [`SystemClock`] for wall-clock lease and retry timing.
    pub fn new(config: RuntimeConfig, state: Arc<S>, secrets: Arc<C>, sink: Arc<K>) -> Self {
        Self {
            config,
            state,
            secrets,
            sink,
            clock: Arc::new(SystemClock),
            connectors: BTreeMap::new(),
            bindings: RwLock::new(BTreeMap::new()),
        }
    }

    /// Replaces the runtime's [`Clock`] (commonly with [`ManualClock`](crate::ManualClock) in tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Returns a shared reference to the configured [`StateStore`].
    pub fn state(&self) -> &Arc<S> {
        &self.state
    }

    /// Returns a shared reference to the configured [`SecretStore`].
    pub fn secrets(&self) -> &Arc<C> {
        &self.secrets
    }

    /// Returns a shared reference to the configured [`EventSink`].
    pub fn sink(&self) -> &Arc<K> {
        &self.sink
    }

    /// Registers an [`IngestConnector`] after validating its [`ConnectorManifest`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidManifest`] if the connector's manifest has
    /// blank required fields.
    pub fn register_connector(
        &mut self,
        connector: Arc<dyn IngestConnector>,
    ) -> Result<(), RuntimeError> {
        connector.manifest().validate()?;
        let id = connector.manifest().id.clone();
        self.connectors.insert(id, connector);
        Ok(())
    }

    /// Binds a [`TenantKey`] to a registered connector ID.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidManifest`] if `binding.tenant` is invalid or
    /// [`RuntimeError::UnknownConnector`] if `binding.connector_id` is not registered.
    pub fn bind_connection(&mut self, binding: ConnectionBinding) -> Result<(), RuntimeError> {
        binding.tenant.validate()?;
        if !self.connectors.contains_key(&binding.connector_id) {
            return Err(RuntimeError::UnknownConnector {
                tenant: binding.tenant,
                connector_id: binding.connector_id,
            });
        }
        let mut guard = self
            .bindings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(binding.tenant.clone(), binding);
        Ok(())
    }

    /// Enables or disables a bound connection and updates its persisted health.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::UnknownConnection`] if `tenant` is not bound or
    /// [`RuntimeError::Store`] if persisting updated health fails.
    pub async fn set_connection_enabled(
        &self,
        tenant: &TenantKey,
        enabled: bool,
    ) -> Result<(), RuntimeError> {
        {
            let mut guard = self
                .bindings
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(binding) = guard.get_mut(tenant) else {
                return Err(RuntimeError::UnknownConnection(tenant.clone()));
            };
            binding.enabled = enabled;
        }

        let prev = self.state.get_health(tenant).await?.unwrap_or_default();
        let next = if enabled {
            if prev.status == HealthStatus::Off {
                ConnectionHealth::ok(prev.last_synced_at_utc)
            } else {
                prev
            }
        } else {
            ConnectionHealth::off(prev.last_synced_at_utc)
        };
        self.state.put_health(tenant, &next).await?;
        Ok(())
    }

    /// Returns the manifests of all registered connectors in deterministic ID order.
    pub fn registered_manifests(&self) -> Vec<&ConnectorManifest> {
        self.connectors
            .values()
            .map(IngestConnector::manifest)
            .collect()
    }

    /// Executes at most one multi-page pull cycle for `tenant`, respecting enablement,
    /// backoff/down deferral, exclusive worker leasing, deduplication, and strict
    /// commit-after-persist cursor ordering.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] if `tenant` is unknown, the connector emits an
    /// invalid or cross-tenant event, or a [`StateStore`] / [`EventSink`] call fails.
    pub async fn sync_once(&self, tenant: &TenantKey) -> Result<SyncOutcome, RuntimeError> {
        let (binding, connector) = self.lookup_connection(tenant)?;

        if !binding.enabled {
            let prev = self.state.get_health(tenant).await?.unwrap_or_default();
            if prev.status != HealthStatus::Off {
                self.state
                    .put_health(tenant, &ConnectionHealth::off(prev.last_synced_at_utc))
                    .await?;
            }
            return Ok(SyncOutcome::Disabled);
        }

        let now = self.clock.now();
        let prev_health = self.state.get_health(tenant).await?.unwrap_or_default();
        if should_defer(&prev_health, now) {
            return Ok(SyncOutcome::Deferred {
                health: prev_health,
            });
        }

        let Some(mut lease) = self
            .state
            .acquire_lease(
                tenant,
                &self.config.worker_id,
                now,
                self.config.lease_ttl_secs,
            )
            .await?
        else {
            return Ok(SyncOutcome::LeaseBusy);
        };

        let sync_res = self
            .sync_with_lease(tenant, connector.as_ref(), &mut lease, &prev_health)
            .await;
        let release_res = self.state.release_lease(&lease).await;

        match (sync_res, release_res) {
            (Ok(outcome), Ok(())) => Ok(outcome),
            (Ok(_), Err(err)) => Err(RuntimeError::Store(err)),
            (Err(err), _) => Err(err),
        }
    }

    /// Handles an untrusted [`PushHint`] doorbell by running an incremental [`sync_once`](Self::sync_once).
    ///
    /// # Errors
    ///
    /// Propagates any [`RuntimeError`] from [`sync_once`](Self::sync_once).
    pub async fn handle_hint(&self, hint: &PushHint) -> Result<SyncOutcome, RuntimeError> {
        self.sync_once(&hint.tenant).await
    }

    /// Probes the upstream connector's `health_check` immediately for `tenant` and
    /// persists the resulting [`ConnectionHealth`].
    ///
    /// Useful after an operator re-authorizes a [`HealthStatus::Down`] connection so
    /// automated sync can resume immediately.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] if `tenant` is unknown or persisting health fails.
    pub async fn check_now(&self, tenant: &TenantKey) -> Result<ConnectionHealth, RuntimeError> {
        let (binding, connector) = self.lookup_connection(tenant)?;
        let prev = self.state.get_health(tenant).await?.unwrap_or_default();

        if !binding.enabled {
            let off = ConnectionHealth::off(prev.last_synced_at_utc);
            self.state.put_health(tenant, &off).await?;
            return Ok(off);
        }

        let now = self.clock.now();
        let next = match connector.health_check(tenant, self.secrets.as_ref()).await {
            Ok(()) => ConnectionHealth::ok(prev.last_synced_at_utc),
            Err(err) => self.health_from_error(&prev, &err, now),
        };
        self.state.put_health(tenant, &next).await?;
        Ok(next)
    }

    /// Returns the persisted [`ConnectionHealth`] for `tenant` (or `Ok`/`Off` default if unset).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::UnknownConnection`] or [`RuntimeError::Store`].
    pub async fn health(&self, tenant: &TenantKey) -> Result<ConnectionHealth, RuntimeError> {
        let (binding, _) = self.lookup_connection(tenant)?;
        let existing = self.state.get_health(tenant).await?;
        Ok(match existing {
            Some(health) => health,
            None if binding.enabled => ConnectionHealth::ok(None),
            None => ConnectionHealth::off(None),
        })
    }

    /// Runs the hybrid push-hint + adaptive fallback-poll loop until `shutdown` signals `true`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] if any sync operation fails fatally at the store or sink boundary.
    pub async fn run(
        &self,
        mut hints: mpsc::Receiver<PushHint>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<RunSummary, RuntimeError> {
        let mut summary = RunSummary::default();
        let mut schedules = self.init_schedules();
        let mut hints_open = true;
        let tick = Duration::from_millis(self.config.tick_interval_ms.max(1));

        loop {
            if *shutdown.borrow() {
                return Ok(summary);
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(summary);
                    }
                }
                maybe_hint = hints.recv(), if hints_open => {
                    match maybe_hint {
                        Some(hint) => {
                            let outcome = self.handle_hint(&hint).await?;
                            summary.hints_processed += 1;
                            record_outcome_metrics(&mut summary, &outcome);
                            self.update_schedule_after_sync(&mut schedules, &hint.tenant, &outcome);
                        }
                        None => {
                            hints_open = false;
                        }
                    }
                }
                () = tokio::time::sleep(tick) => {
                    self.run_due_polls(&mut schedules, &mut summary).await?;
                }
            }
        }
    }

    fn lookup_connection(
        &self,
        tenant: &TenantKey,
    ) -> Result<(ConnectionBinding, Arc<dyn IngestConnector>), RuntimeError> {
        let binding = {
            let guard = self.bindings.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .get(tenant)
                .cloned()
                .ok_or_else(|| RuntimeError::UnknownConnection(tenant.clone()))?
        };
        let connector = self
            .connectors
            .get(&binding.connector_id)
            .cloned()
            .ok_or_else(|| RuntimeError::UnknownConnector {
                tenant: binding.tenant.clone(),
                connector_id: binding.connector_id.clone(),
            })?;
        Ok((binding, connector))
    }

    async fn sync_with_lease(
        &self,
        tenant: &TenantKey,
        connector: &dyn IngestConnector,
        lease: &mut Lease,
        prev_health: &ConnectionHealth,
    ) -> Result<SyncOutcome, RuntimeError> {
        let mut emitted = 0_usize;
        let mut deduped = 0_usize;
        let mut pages = 0_usize;
        let mut latest_cursor = self.state.get_cursor(tenant).await?;

        loop {
            let batch = match connector
                .pull(tenant, latest_cursor.as_ref(), self.secrets.as_ref())
                .await
            {
                Ok(batch) => batch,
                Err(err) => {
                    let health = self.health_from_error(prev_health, &err, self.clock.now());
                    self.state.put_health(tenant, &health).await?;
                    return Ok(SyncOutcome::Failed { error: err, health });
                }
            };

            let (page_emitted, page_deduped, next_cursor, has_more) =
                self.persist_batch(tenant, batch).await?;
            emitted += page_emitted;
            deduped += page_deduped;
            pages += 1;
            if let Some(cursor) = next_cursor {
                latest_cursor = Some(cursor);
            }

            if !has_more || pages >= self.config.max_pages_per_sync {
                break;
            }

            *lease = self
                .state
                .renew_lease(lease, self.clock.now(), self.config.lease_ttl_secs)
                .await?;
        }

        let ok_health = ConnectionHealth::ok(Some(self.clock.now()));
        self.state.put_health(tenant, &ok_health).await?;

        Ok(SyncOutcome::Synced {
            emitted,
            deduped,
            pages,
            cursor: latest_cursor,
        })
    }

    async fn persist_batch(
        &self,
        tenant: &TenantKey,
        batch: SyncBatch,
    ) -> Result<(usize, usize, Option<Cursor>, bool), RuntimeError> {
        let (fresh_events, fresh_identities, deduped) =
            self.filter_fresh_events(tenant, batch.events).await?;

        let emitted = fresh_events.len();
        if !fresh_events.is_empty() {
            // Commit-after-persist order:
            // 1) Deliver canonical events downstream.
            // 2) Record seen deduplication keys.
            // 3) Advance durable cursor below.
            self.sink.emit_batch(&fresh_events).await?;
            self.state
                .mark_seen(tenant, &fresh_identities, self.clock.now())
                .await?;
        }

        if let Some(ref next_cursor) = batch.next_cursor {
            self.state.put_cursor(tenant, next_cursor).await?;
        }

        Ok((emitted, deduped, batch.next_cursor, batch.has_more))
    }

    async fn filter_fresh_events(
        &self,
        tenant: &TenantKey,
        events: Vec<SignalEvent>,
    ) -> Result<(Vec<SignalEvent>, Vec<ExternalIdentity>, usize), RuntimeError> {
        let mut seen_in_page = BTreeSet::new();
        let mut fresh_events = Vec::new();
        let mut fresh_identities = Vec::new();
        let mut deduped = 0_usize;

        for event in events {
            event.validate()?;
            if &event.tenant != tenant {
                return Err(RuntimeError::TenantMismatch {
                    expected: tenant.clone(),
                    actual: event.tenant,
                });
            }
            let identity = event.external_identity();
            if !seen_in_page.insert(identity.clone())
                || self.state.is_duplicate(tenant, &identity).await?
            {
                deduped += 1;
                continue;
            }
            fresh_identities.push(identity);
            fresh_events.push(event);
        }

        Ok((fresh_events, fresh_identities, deduped))
    }

    fn health_from_error(
        &self,
        prev: &ConnectionHealth,
        error: &ConnectorError,
        now: Timestamp,
    ) -> ConnectionHealth {
        let failures = prev.consecutive_failures.saturating_add(1);
        match compute_retry_delay(&self.config.backoff, &error.directive, failures) {
            Some(delay_secs) => {
                let delta = i64::try_from(delay_secs).unwrap_or(i64::MAX);
                ConnectionHealth::warn(
                    error.message.clone(),
                    prev.last_synced_at_utc,
                    failures,
                    Some(now.plus_secs(delta)),
                )
            }
            None => {
                ConnectionHealth::down(error.message.clone(), prev.last_synced_at_utc, failures)
            }
        }
    }

    fn init_schedules(&self) -> BTreeMap<TenantKey, PollSchedule> {
        let now = self.clock.now();
        let initial_delay = i64::try_from(self.config.poll_interval_secs).unwrap_or(i64::MAX);
        let guard = self.bindings.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .values()
            .map(|b| {
                (
                    b.tenant.clone(),
                    PollSchedule {
                        empty_streak: 0,
                        next_poll_at: now.plus_secs(initial_delay),
                    },
                )
            })
            .collect()
    }

    async fn run_due_polls(
        &self,
        schedules: &mut BTreeMap<TenantKey, PollSchedule>,
        summary: &mut RunSummary,
    ) -> Result<(), RuntimeError> {
        let now = self.clock.now();
        let enabled_tenants: Vec<TenantKey> = {
            let guard = self.bindings.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .values()
                .filter(|b| b.enabled)
                .map(|b| b.tenant.clone())
                .collect()
        };

        for tenant in enabled_tenants {
            let due = schedules
                .get(&tenant)
                .is_none_or(|sched| sched.next_poll_at.is_expired_at(now));
            if !due {
                continue;
            }
            let outcome = self.sync_once(&tenant).await?;
            summary.polls_executed += 1;
            record_outcome_metrics(summary, &outcome);
            self.update_schedule_after_sync(schedules, &tenant, &outcome);
        }
        Ok(())
    }

    fn update_schedule_after_sync(
        &self,
        schedules: &mut BTreeMap<TenantKey, PollSchedule>,
        tenant: &TenantKey,
        outcome: &SyncOutcome,
    ) {
        let now = self.clock.now();
        let entry = schedules.entry(tenant.clone()).or_insert(PollSchedule {
            empty_streak: 0,
            next_poll_at: now,
        });

        match outcome {
            SyncOutcome::Synced { emitted, .. } => {
                if *emitted > 0 {
                    entry.empty_streak = 0;
                } else {
                    entry.empty_streak = entry.empty_streak.saturating_add(1);
                }
                let interval_secs = if entry.empty_streak >= self.config.empty_polls_before_idle {
                    self.config.idle_poll_interval_secs
                } else {
                    self.config.poll_interval_secs
                };
                let delta = i64::try_from(interval_secs).unwrap_or(i64::MAX);
                entry.next_poll_at = now.plus_secs(delta);
            }
            SyncOutcome::Deferred { health } | SyncOutcome::Failed { health, .. } => {
                if let Some(retry_at) = health.next_retry_at_utc {
                    entry.next_poll_at = retry_at;
                } else {
                    let delta =
                        i64::try_from(self.config.idle_poll_interval_secs).unwrap_or(i64::MAX);
                    entry.next_poll_at = now.plus_secs(delta);
                }
            }
            SyncOutcome::LeaseBusy | SyncOutcome::Disabled => {
                let delta = i64::try_from(self.config.poll_interval_secs).unwrap_or(i64::MAX);
                entry.next_poll_at = now.plus_secs(delta);
            }
        }
    }
}

fn should_defer(health: &ConnectionHealth, now: Timestamp) -> bool {
    match health.status {
        HealthStatus::Down => true,
        HealthStatus::Warn => health
            .next_retry_at_utc
            .is_some_and(|retry_at| !retry_at.is_expired_at(now)),
        HealthStatus::Ok | HealthStatus::Off => false,
    }
}

fn record_outcome_metrics(summary: &mut RunSummary, outcome: &SyncOutcome) {
    if let SyncOutcome::Synced {
        emitted, deduped, ..
    } = outcome
    {
        summary.events_emitted += emitted;
        summary.events_deduped += deduped;
    }
}
