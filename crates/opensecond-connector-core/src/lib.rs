//! # `opensecond-connector-core`
//!
//! **Pure zero-I/O connector contracts and canonical signal primitives** for the
//! OpenSecond Connectors ecosystem.
//!
//! `opensecond-connector-core` deliberately depends only on `serde`, `serde_json`, and
//! `thiserror` — zero `tokio`, zero SQLite, zero HTTP clients. Every
//! implementation detail (async runtime, database driver, webhook server, or
//! provider SDK) sits outside this boundary behind pure data structures and
//! boxed-future ports.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. [`time`] (`src/time.rs`) — Dependency-free UTC [`Timestamp`] with civil
//!    calendar helpers (`Timestamp::from_ymd`, ISO-8601 `Display`).
//! 2. [`tenant`] (`src/tenant.rs`) — Multi-tenant [`ScopeId`] and [`TenantKey`]
//!    used across every cursor, lease, secret, deduplication record, and event.
//! 3. [`error`] (`src/error.rs`) — Typed [`ConnectorError`], [`StoreError`],
//!    [`SecretError`], [`SinkError`], and [`CoreError`].
//! 4. [`manifest`] (`src/manifest.rs`) — Declarative [`ConnectorManifest`],
//!    [`AuthFlow`], and [`Capabilities`] for 1-step onboarding UIs.
//! 5. [`signal`] (`src/signal.rs`) — Canonical [`SignalEvent`], [`SignalKind`],
//!    [`ExternalIdentity`], and [`AttachmentRef`].
//! 6. [`sync`] (`src/sync.rs`) — [`Cursor`], [`SyncBatch`], [`PushHint`],
//!    [`Lease`], [`ConnectionHealth`], [`RetryDirective`], [`ActionRequest`],
//!    and [`ActionReceipt`].
//! 7. [`discovery`] (`src/discovery.rs`) — Read-only post-connect
//!    [`DiscoverySummary`] and [`DiscoveredResource`].
//! 8. [`traits`] (`src/traits.rs`) — Hexagonal ports [`IngestConnector`],
//!    [`ActionConnector`], [`DiscoveryConnector`], [`StateStore`], [`SecretStore`],
//!    and [`EventSink`].
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use opensecond_connector_core::{
//!     AuthFlow, Capabilities, ConnectorManifest, SignalEvent, SignalKind, TenantKey, Timestamp,
//! };
//!
//! let manifest = ConnectorManifest::new(
//!     "gmail",
//!     "Gmail",
//!     "Incremental Gmail History API bridge",
//!     AuthFlow::OAuth2Pkce,
//! )
//! .with_capabilities(Capabilities::read_watch())
//! .with_setup_step("Authorize read-only Gmail access");
//! manifest.validate()?;
//!
//! let tenant = TenantKey::owner("gmail-primary");
//! let now = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
//! let event = SignalEvent::new(
//!     tenant,
//!     "gmail",
//!     "alice@example.com",
//!     "msg-101",
//!     now,
//!     now,
//!     SignalKind::Message,
//!     "Design review moved to 14:00 UTC.",
//! )
//! .with_thread_key("thr-10")
//! .with_sender_key("bob@example.com")
//! .with_header("subject", "Design review");
//!
//! event.validate()?;
//! assert_eq!(event.external_identity().external_id, "msg-101");
//! # Ok::<(), opensecond_connector_core::CoreError>(())
//! ```

pub mod discovery;
pub mod error;
pub mod manifest;
pub mod signal;
pub mod sync;
pub mod tenant;
pub mod time;
pub mod traits;

pub use discovery::{DiscoveredResource, DiscoverySummary};
pub use error::{ConnectorError, CoreError, SecretError, SinkError, StoreError};
pub use manifest::{
    ActionGroupSpec, ActionPolicyDefault, AuthFlow, Capabilities, ConnectorManifest,
};
pub use signal::{AttachmentRef, ExternalIdentity, SignalEvent, SignalKind};
pub use sync::{
    ActionAttachment, ActionReceipt, ActionRequest, ConnectionHealth, ConnectionMeta, Cursor,
    HealthStatus, Lease, PushHint, RetryDirective, SyncBatch, WatchState,
};
pub use tenant::{ScopeId, TenantKey};
pub use time::{SECONDS_PER_DAY, Timestamp};
pub use traits::{
    ActionConnector, AttachmentResolver, BoxFuture, DiscoveryConnector, EventSink, IngestConnector,
    SecretStore, StateStore, WatchConnector,
};
