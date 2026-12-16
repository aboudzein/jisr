//! Synchronization primitives: cursors, push hints, leases, health, retry directives, and actions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;
use crate::signal::{AttachmentRef, SignalEvent};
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

/// Attachment supplied with an outbound [`ActionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionAttachment {
    /// Small attachment carried inline as a `Base64`-encoded payload.
    Inline {
        /// Attachment filename shown to recipients.
        filename: String,
        /// `MIME` media type (for example `"application/pdf"`).
        mime_type: String,
        /// Standard `Base64`-encoded payload bytes.
        data_base64: String,
    },
    /// Lazy attachment pointer resolved through an [`AttachmentResolver`](crate::AttachmentResolver).
    Reference(AttachmentRef),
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
    /// Structured `JSON` payload for the action verb.
    pub payload: Value,
    /// Optional outbound attachments carried inline or by lazy reference.
    #[serde(default)]
    pub attachments: Vec<ActionAttachment>,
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
            attachments: Vec::new(),
        }
    }

    /// Appends an [`ActionAttachment`] to this outbound request.
    #[must_use]
    pub fn with_attachment(mut self, attachment: ActionAttachment) -> Self {
        self.attachments.push(attachment);
        self
    }
}

/// Receipt returned after an [`ActionConnector`](crate::ActionConnector) executes an action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReceipt {
    /// Provider-assigned identifier for the created/updated remote object, if any.
    pub external_id: Option<String>,
    /// `UTC` timestamp when the action completed.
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

/// Persisted push-watch or webhook subscription state for one [`TenantKey`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchState {
    /// Provider-assigned watch or subscription identifier.
    pub watch_id: String,
    /// Optional upstream resource path or topic bound to the watch.
    pub resource_id: Option<String>,
    /// `UTC` timestamp when the watch expires if not renewed.
    pub expires_at_utc: Timestamp,
    /// `UTC` timestamp when the watch was created or most recently renewed.
    pub renewed_at_utc: Timestamp,
    /// Additional provider-specific metadata (for example client state or topic).
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl WatchState {
    /// Constructs a [`WatchState`] with empty resource identifier and metadata.
    pub fn new(
        watch_id: impl Into<String>,
        expires_at_utc: Timestamp,
        renewed_at_utc: Timestamp,
    ) -> Self {
        Self {
            watch_id: watch_id.into(),
            resource_id: None,
            expires_at_utc,
            renewed_at_utc,
            metadata: BTreeMap::new(),
        }
    }

    /// Sets the upstream resource or topic identifier associated with this watch.
    #[must_use]
    pub fn with_resource_id(mut self, resource_id: impl Into<String>) -> Self {
        self.resource_id = Some(resource_id.into());
        self
    }

    /// Inserts a provider-specific metadata entry.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    /// Returns `true` when the watch will expire at or before `deadline`.
    pub const fn is_expiring_by(&self, deadline: Timestamp) -> bool {
        self.expires_at_utc.is_expired_at(deadline)
    }

    /// Validates that `watch_id` is non-empty and not whitespace-only.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if `watch_id` is blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.watch_id.trim().is_empty() {
            return Err(CoreError::EmptyField("watch.watch_id"));
        }
        Ok(())
    }
}

/// Multi-tenant registry metadata associating a [`TenantKey`] with a connector and optional owner.
///
/// Lifecycle fields (`label`, `paused_at_utc`, `paused_by`, `snoozed_until_utc`, `scope`)
/// are `#[serde(default)]` so records serialized before they existed still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionMeta {
    /// Tenant connection identity (`scope`, `connection_id`).
    pub tenant: TenantKey,
    /// Registered connector manifest `id` (for example `"gmail"` or `"slack"`).
    pub connector_id: String,
    /// Optional user/owner identifier within `tenant.scope` (`None` for workspace-wide connections).
    pub owner_id: Option<String>,
    /// Optional human-readable account label (for example email address or workspace name).
    pub account_label: Option<String>,
    /// Whether synchronization and actions are enabled for this connection.
    pub enabled: bool,
    /// `UTC` timestamp of the last metadata update.
    pub updated_at_utc: Timestamp,
    /// Optional user-chosen display label (for example `"Work inbox"`).
    #[serde(default)]
    pub label: Option<String>,
    /// `UTC` instant the connection was paused; `None` while active.
    #[serde(default)]
    pub paused_at_utc: Option<Timestamp>,
    /// Opaque identifier of whoever paused the connection (user, operator, or policy).
    #[serde(default)]
    pub paused_by: Option<String>,
    /// Sync is temporarily suspended until this `UTC` instant (exclusive).
    #[serde(default)]
    pub snoozed_until_utc: Option<Timestamp>,
    /// Structured, connector-defined resource scope (for example folders, labels, or repositories).
    #[serde(default)]
    pub scope: Option<Value>,
}

impl ConnectionMeta {
    /// Constructs an enabled [`ConnectionMeta`] without owner or display label.
    pub fn new(
        tenant: TenantKey,
        connector_id: impl Into<String>,
        updated_at_utc: Timestamp,
    ) -> Self {
        Self {
            tenant,
            connector_id: connector_id.into(),
            owner_id: None,
            account_label: None,
            enabled: true,
            updated_at_utc,
            label: None,
            paused_at_utc: None,
            paused_by: None,
            snoozed_until_utc: None,
            scope: None,
        }
    }

    /// Sets an optional user-chosen display label.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets the structured resource scope (folders, labels, repositories, ...).
    #[must_use]
    pub fn with_scope(mut self, scope: Value) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Returns `true` while the connection is paused (`paused_at_utc` is set).
    pub const fn is_paused(&self) -> bool {
        self.paused_at_utc.is_some()
    }

    /// Returns `true` if a snooze deadline is set and still in the future at `now`.
    pub fn is_snoozed_at(&self, now: Timestamp) -> bool {
        self.snoozed_until_utc
            .is_some_and(|until| !until.is_expired_at(now))
    }

    /// Returns `true` if background sync should be skipped at `now` (paused or snoozed).
    pub fn is_sync_suspended_at(&self, now: Timestamp) -> bool {
        self.is_paused() || self.is_snoozed_at(now)
    }

    /// Marks the connection paused at `now` by the optional opaque actor `paused_by`.
    ///
    /// Re-pausing an already paused connection keeps the original `paused_at_utc`.
    pub fn pause(&mut self, paused_by: Option<String>, now: Timestamp) {
        if self.paused_at_utc.is_none() {
            self.paused_at_utc = Some(now);
        }
        self.paused_by = paused_by;
        self.updated_at_utc = now;
    }

    /// Clears both the pause marker and any snooze deadline.
    pub fn resume(&mut self, now: Timestamp) {
        self.paused_at_utc = None;
        self.paused_by = None;
        self.snoozed_until_utc = None;
        self.updated_at_utc = now;
    }

    /// Sets (or clears with `None`) the snooze deadline.
    pub fn snooze(&mut self, until: Option<Timestamp>, now: Timestamp) {
        self.snoozed_until_utc = until;
        self.updated_at_utc = now;
    }

    /// Replaces (or clears with `None`) the structured resource scope.
    pub fn set_scope(&mut self, scope: Option<Value>, now: Timestamp) {
        self.scope = scope;
        self.updated_at_utc = now;
    }

    /// Sets an optional owner/user identifier inside `tenant.scope`.
    #[must_use]
    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Self {
        self.owner_id = Some(owner_id.into());
        self
    }

    /// Sets an optional human-readable account label.
    #[must_use]
    pub fn with_account_label(mut self, account_label: impl Into<String>) -> Self {
        self.account_label = Some(account_label.into());
        self
    }

    /// Sets whether this connection is administratively enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Validates that `tenant` and `connector_id` are non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyField`] if `tenant` or `connector_id` is blank.
    pub fn validate(&self) -> Result<(), CoreError> {
        self.tenant.validate()?;
        if self.connector_id.trim().is_empty() {
            return Err(CoreError::EmptyField("connection.connector_id"));
        }
        Ok(())
    }
}
