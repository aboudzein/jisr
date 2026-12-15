//! Runtime tuning configuration and tenant connection bindings.

use opensecond_connector_core::TenantKey;

use crate::backoff::BackoffPolicy;

/// Configuration governing lease TTLs, adaptive polling intervals, and retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Unique worker replica identifier stamped onto acquired leases.
    pub worker_id: String,
    /// Lease duration in seconds granted per acquisition/renewal.
    pub lease_ttl_secs: u64,
    /// Base background fallback poll interval in seconds while data is arriving.
    pub poll_interval_secs: u64,
    /// Extended background poll interval in seconds after consecutive empty polls.
    pub idle_poll_interval_secs: u64,
    /// Consecutive empty polls required before switching to `idle_poll_interval_secs`.
    pub empty_polls_before_idle: u32,
    /// Maximum pages pulled inside a single `sync_once` turn to preserve fairness.
    pub max_pages_per_sync: usize,
    /// Backoff and `Retry-After` bounds.
    pub backoff: BackoffPolicy,
    /// Scheduler loop wake granularity in milliseconds.
    pub tick_interval_ms: u64,
    /// Minimum remaining watch lifetime (seconds) before triggering proactive renewal.
    pub watch_renew_lead_secs: u64,
    /// Interval in seconds between scheduled push-watch expiry checks in [`ConnectorRuntime::run`](crate::ConnectorRuntime::run).
    pub watch_check_interval_secs: u64,
}

impl RuntimeConfig {
    /// Creates a [`RuntimeConfig`] using defaults and the given `worker_id`.
    pub fn with_worker_id(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            ..Self::default()
        }
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            worker_id: "connectors-worker-1".to_owned(),
            lease_ttl_secs: 30,
            poll_interval_secs: 60,
            idle_poll_interval_secs: 300,
            empty_polls_before_idle: 3,
            max_pages_per_sync: 32,
            backoff: BackoffPolicy::default(),
            tick_interval_ms: 50,
            watch_renew_lead_secs: 86_400,
            watch_check_interval_secs: 3_600,
        }
    }
}

/// Associates one [`TenantKey`] with a registered [`IngestConnector`](opensecond_connector_core::IngestConnector) ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionBinding {
    /// Tenant connection identity (`scope`, `connection_id`).
    pub tenant: TenantKey,
    /// Manifest `id` of the connector implementation serving this connection.
    pub connector_id: String,
    /// Optional user/owner identifier within `tenant.scope` (`None` for workspace-wide connections).
    pub owner_id: Option<String>,
    /// Administrative enable flag (`false` keeps health at `HealthStatus::Off`).
    pub enabled: bool,
}

impl ConnectionBinding {
    /// Creates an enabled binding between `tenant` and `connector_id`.
    pub fn new(tenant: TenantKey, connector_id: impl Into<String>) -> Self {
        Self {
            tenant,
            connector_id: connector_id.into(),
            owner_id: None,
            enabled: true,
        }
    }

    /// Associates an optional per-user owner identifier with this connection binding.
    #[must_use]
    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Self {
        self.owner_id = Some(owner_id.into());
        self
    }

    /// Sets whether this connection is enabled (`true`) or disabled (`false`).
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}
