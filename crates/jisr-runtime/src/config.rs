//! Runtime tuning configuration and tenant connection bindings.

use jisr_core::TenantKey;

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
            worker_id: "jisr-worker-1".to_owned(),
            lease_ttl_secs: 30,
            poll_interval_secs: 60,
            idle_poll_interval_secs: 300,
            empty_polls_before_idle: 3,
            max_pages_per_sync: 32,
            backoff: BackoffPolicy::default(),
            tick_interval_ms: 50,
        }
    }
}

/// Associates one [`TenantKey`] with a registered [`IngestConnector`](jisr_core::IngestConnector) ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionBinding {
    /// Tenant connection identity (`scope`, `connection_id`).
    pub tenant: TenantKey,
    /// Manifest `id` of the connector implementation serving this connection.
    pub connector_id: String,
    /// Administrative enable flag (`false` keeps health at `HealthStatus::Off`).
    pub enabled: bool,
}

impl ConnectionBinding {
    /// Creates an enabled binding between `tenant` and `connector_id`.
    pub fn new(tenant: TenantKey, connector_id: impl Into<String>) -> Self {
        Self {
            tenant,
            connector_id: connector_id.into(),
            enabled: true,
        }
    }

    /// Sets whether this connection is enabled (`true`) or disabled (`false`).
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}
