//! Synchronization primitives: cursors, push hints, leases, health, retry directives, and actions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::signal::SignalEvent;
use crate::tenant::TenantKey;
use crate::time::Timestamp;

/// Opaque incremental sync bookmark persisted after durable sink emission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// Provider-opaque checkpoint token (for example Gmail `historyId` or Slack `ts`).
    pub token: String,
    /// UTC timestamp when this cursor was issued or advanced.
    pub updated_at_utc: Timestamp,
}

impl Cursor {
    /// Creates a cursor checkpoint with an opaque token and UTC timestamp.
    pub fn new(token: impl Into<String>, updated_at_utc: Timestamp) -> Self {
        Self {
            token: token.into(),
            updated_at_utc,
        }
    }
}

/// One page returned by [`IngestConnector::pull`](crate::IngestConnector::pull).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncBatch {
    /// Canonical inbound events ordered oldest-to-newest where supported by the upstream.
    pub events: Vec<SignalEvent>,
    /// Next cursor to commit **only after** `events` are durably persisted to the sink.
    pub next_cursor: Option<Cursor>,
    /// Whether the upstream indicates additional pages are immediately available.
    pub has_more: bool,
}

impl SyncBatch {
    /// Constructs a populated or empty [`SyncBatch`].
    pub fn new(events: Vec<SignalEvent>, next_cursor: Option<Cursor>, has_more: bool) -> Self {
        Self {
            events,
            next_cursor,
            has_more,
        }
    }

    /// Constructs an empty batch carrying an optional updated cursor with `has_more = false`.
    pub fn empty(next_cursor: Option<Cursor>) -> Self {
        Self {
            events: Vec::new(),
            next_cursor,
            has_more: false,
        }
    }
}

/// Untrusted doorbell notification signaling that a tenant may have new events upstream.
///
/// A `PushHint` never carries canonical event payloads directly on the fast path
/// (webhooks can drop, reorder, or truncate payloads); instead it triggers an
/// immediate incremental pull from the tenant's durable [`Cursor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushHint {
    /// Target connection to wake immediately.
    pub tenant: TenantKey,
    /// Optional provider hint metadata (for example webhook `historyId`), used only for diagnostics.
    pub hint_token: Option<String>,
    /// UTC timestamp when the push hint arrived at the webhook/socket edge.
    pub received_at_utc: Timestamp,
}

impl PushHint {
    /// Creates a push hint for `tenant`.
    pub fn new(tenant: TenantKey, received_at_utc: Timestamp) -> Self {
        Self {
            tenant,
            hint_token: None,
            received_at_utc,
        }
    }

    /// Attaches an optional diagnostic provider hint token.
    #[must_use]
    pub fn with_hint_token(mut self, hint_token: impl Into<String>) -> Self {
        self.hint_token = Some(hint_token.into());
        self
    }
}

/// Exclusive per-tenant worker lease with a monotonically increasing fencing token.
///
/// Leases prevent two worker replicas from polling and mutating the same
/// tenant cursor concurrently. Whenever an expired lease is taken over,
/// `fencing_token` increases strictly so stale workers cannot renew or overwrite
/// newer progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Tenant connection locked by this lease.
    pub tenant: TenantKey,
    /// Identifier of the worker replica currently holding the lease.
    pub owner_id: String,
    /// Monotonically increasing fencing epoch incremented on every acquisition.
    pub fencing_token: u64,
    /// UTC deadline after which another worker may steal the lease.
    pub expires_at_utc: Timestamp,
}

impl Lease {
    /// Returns `true` when `now` has reached or passed `expires_at_utc`.
    pub const fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires_at_utc.is_expired_at(now)
    }
}

/// Coarse operational health band for a tenant connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Connection is healthy and syncing normally.
    Ok,
    /// Temporary error or rate limit encountered; automated backoff retry is scheduled.
    Warn,
    /// Authentication expired or fatal error; automated sync pauses until operator intervention.
    Down,
    /// Connection intentionally disabled by configuration or user toggle.
    Off,
}

/// Persisted operational health state for one [`TenantKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionHealth {
    /// Current coarse health band.
    pub status: HealthStatus,
    /// Most recent error message if the connection is `Warn` or `Down`.
    pub last_error: Option<String>,
    /// UTC timestamp of the last successful sync or health probe.
    pub last_synced_at_utc: Option<Timestamp>,
    /// Count of consecutive failed sync attempts since the last success.
    pub consecutive_failures: u32,
    /// Earliest UTC timestamp when automated retries should resume (for backoff / `429`).
    pub next_retry_at_utc: Option<Timestamp>,
}

impl ConnectionHealth {
    /// Builds a healthy [`HealthStatus::Ok`] record with zero consecutive failures.
    pub fn ok(last_synced_at_utc: Option<Timestamp>) -> Self {
        Self {
            status: HealthStatus::Ok,
            last_error: None,
            last_synced_at_utc,
            consecutive_failures: 0,
            next_retry_at_utc: None,
        }
    }

    /// Builds a degraded [`HealthStatus::Warn`] record scheduled for retry at `next_retry_at_utc`.
    pub fn warn(
        last_error: impl Into<String>,
        last_synced_at_utc: Option<Timestamp>,
        consecutive_failures: u32,
        next_retry_at_utc: Option<Timestamp>,
    ) -> Self {
        Self {
            status: HealthStatus::Warn,
            last_error: Some(last_error.into()),
            last_synced_at_utc,
            consecutive_failures,
            next_retry_at_utc,
        }
    }

    /// Builds a paused [`HealthStatus::Down`] record requiring operator recovery or `check_now`.
    pub fn down(
        last_error: impl Into<String>,
        last_synced_at_utc: Option<Timestamp>,
        consecutive_failures: u32,
    ) -> Self {
        Self {
            status: HealthStatus::Down,
            last_error: Some(last_error.into()),
            last_synced_at_utc,
            consecutive_failures,
            next_retry_at_utc: None,
        }
    }

    /// Builds an administratively disabled [`HealthStatus::Off`] record.
    pub fn off(last_synced_at_utc: Option<Timestamp>) -> Self {
        Self {
            status: HealthStatus::Off,
            last_error: None,
            last_synced_at_utc,
            consecutive_failures: 0,
            next_retry_at_utc: None,
        }
    }
}

impl Default for ConnectionHealth {
    fn default() -> Self {
        Self::ok(None)
    }
}

/// Retry classification attached to [`ConnectorError`](crate::ConnectorError).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryDirective {
    /// Upstream rate-limited the connector and requested waiting `retry_after_secs`.
    RateLimited {
        /// Minimum cooldown interval advertised by the provider.
        retry_after_secs: u64,
    },
    /// Temporary transport or upstream error appropriate for exponential backoff.
    Transient,
    /// Credentials expired or were revoked; pause automated retries until re-auth.
    AuthExpired,
    /// Permanent misconfiguration or unsupported request; halt automated retries.
    Fatal,
}

/// Idempotent outbound action request dispatched to an [`ActionConnector`](crate::ActionConnector).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Target tenant connection on which the outbound action acts.
    pub tenant: TenantKey,
    /// Caller-supplied idempotency key preventing duplicate external side effects.
    pub idempotency_key: String,
    /// Provider action verb (for example `"send_message"`, `"create_draft"`, `"post_reply"`).
    pub action: String,
    /// Structured JSON payload for the action verb.
    pub payload: Value,
}

impl ActionRequest {
    /// Constructs an outbound [`ActionRequest`].
    pub fn new(
        tenant: TenantKey,
        idempotency_key: impl Into<String>,
        action: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            tenant,
            idempotency_key: idempotency_key.into(),
            action: action.into(),
            payload,
        }
    }
}

/// Receipt returned after an [`ActionConnector`](crate::ActionConnector) executes an action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReceipt {
    /// Provider-assigned identifier for the created/updated remote object, if any.
    pub external_id: Option<String>,
    /// UTC timestamp when the action completed.
    pub completed_at_utc: Timestamp,
    /// Additional provider receipt fields.
    pub metadata: BTreeMap<String, Value>,
}

impl ActionReceipt {
    /// Constructs an [`ActionReceipt`] with empty metadata.
    pub fn new(external_id: Option<String>, completed_at_utc: Timestamp) -> Self {
        Self {
            external_id,
            completed_at_utc,
            metadata: BTreeMap::new(),
        }
    }
}
