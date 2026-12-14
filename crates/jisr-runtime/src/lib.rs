//! # `jisr-runtime`
//!
//! **Async Tokio ingestion engine** executing hybrid push-hint + cursor-pull
//! pipelines over [`jisr_core`] contracts.
//!
//! While `jisr-core` defines pure data schemas and ports with zero runtime
//! dependencies, `jisr-runtime` provides the imperative orchestration shell:
//! exclusive worker lease fencing, strict commit-after-persist deduplication,
//! exponential backoff, `429 Retry-After` deferral, `AuthExpired` quarantine,
//! and a hybrid background scheduler.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. [`clock`] (`src/clock.rs`) — Pluggable [`Clock`], [`SystemClock`], and
//!    deterministic [`ManualClock`].
//! 2. [`backoff`] (`src/backoff.rs`) — [`BackoffPolicy`] and pure
//!    [`compute_retry_delay`] handling `RateLimited`, `Transient`, `AuthExpired`,
//!    and `Fatal`.
//! 3. [`config`] (`src/config.rs`) — [`RuntimeConfig`] and [`ConnectionBinding`].
//! 4. [`memory`] (`src/memory.rs`) — Reference [`InMemoryStateStore`],
//!    [`InMemorySecretStore`], [`InMemoryEventSink`], and [`MockConnector`].
//! 5. [`engine`] (`src/engine.rs`) — [`JisrRuntime`], [`SyncOutcome`],
//!    [`RunSummary`], and [`RuntimeError`].
//!
//! Next, run the multi-tenant simulation (`examples/walkthrough.rs`):
//! ```bash
//! cargo run -p jisr-runtime --example walkthrough
//! ```
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use std::sync::Arc;
//! use jisr_core::{
//!     AuthFlow, ConnectorManifest, Cursor, PushHint, SignalEvent, SignalKind, SyncBatch,
//!     TenantKey, Timestamp,
//! };
//! use jisr_runtime::{
//!     ConnectionBinding, InMemoryEventSink, InMemorySecretStore, InMemoryStateStore, JisrRuntime,
//!     ManualClock, MockConnector, RuntimeConfig, SyncOutcome,
//! };
//!
//! let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
//! let tenant = TenantKey::owner("gmail-primary");
//! let manifest = ConnectorManifest::new("gmail", "Gmail", "Mail bridge", AuthFlow::OAuth2Pkce);
//! let connector = Arc::new(MockConnector::new(manifest));
//! connector.push_batch(
//!     &tenant,
//!     SyncBatch::new(
//!         vec![SignalEvent::new(
//!             tenant.clone(),
//!             "gmail",
//!             "alice@example.com",
//!             "msg-1",
//!             t0,
//!             t0,
//!             SignalKind::Message,
//!             "Hello from Jisr",
//!         )],
//!         Some(Cursor::new("hist-10", t0)),
//!         false,
//!     ),
//! );
//!
//! let sink = Arc::new(InMemoryEventSink::new());
//! let mut runtime = JisrRuntime::new(
//!     RuntimeConfig::default(),
//!     Arc::new(InMemoryStateStore::new()),
//!     Arc::new(InMemorySecretStore::new()),
//!     sink.clone(),
//! )
//! .with_clock(Arc::new(ManualClock::new(t0)));
//!
//! runtime.register_connector(connector)?;
//! runtime.bind_connection(ConnectionBinding::new(tenant.clone(), "gmail"))?;
//!
//! let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
//! rt.block_on(async {
//!     let outcome = runtime.handle_hint(&PushHint::new(tenant.clone(), t0)).await?;
//!     assert!(matches!(outcome, SyncOutcome::Synced { emitted: 1, deduped: 0, .. }));
//!     assert_eq!(sink.len(), 1);
//!     Ok::<(), jisr_runtime::RuntimeError>(())
//! })?;
//! # Ok::<(), jisr_runtime::RuntimeError>(())
//! ```

pub mod actions;
pub mod backoff;
pub mod clock;
pub mod config;
pub mod engine;
pub mod memory;
pub mod sink;

pub use actions::{ActionDispatcher, ActionError, ActionOutcome};
pub use backoff::{BackoffPolicy, compute_retry_delay};
pub use clock::{Clock, ManualClock, SystemClock};
pub use config::{ConnectionBinding, RuntimeConfig};
pub use engine::{JisrRuntime, RunSummary, RuntimeError, SyncOutcome, WatchOutcome};
pub use memory::{
    InMemoryEventSink, InMemorySecretStore, InMemoryStateStore, MockActionConnector, MockConnector,
    MockResponse, MockWatchConnector,
};
pub use sink::FanOutEventSink;
