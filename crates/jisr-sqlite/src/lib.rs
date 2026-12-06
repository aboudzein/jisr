//! # `jisr-sqlite`
//!
//! **Bundled SQLite persistence adapter** implementing [`jisr_core::StateStore`]
//! and [`jisr_core::EventSink`] for single-user desktop apps and multi-tenant
//! embedded deployments.
//!
//! Enabled via `rusqlite`'s `bundled` feature, requiring zero system
//! `libsqlite3` installation.
//!
//! ---
//!
//! ## Reading Tour (Recommended Order)
//!
//! 1. `schema` (`src/schema.rs`) — `WAL` pragmas, `foreign_keys = ON`,
//!    `schema_migrations`, and multi-tenant `(scope, connection_id)` tables
//!    (`jisr_cursors`, `jisr_dedupe`, `jisr_leases`, `jisr_health`, `jisr_events`).
//! 2. [`store`] (`src/store.rs`) — [`SqliteStore`] implementing both
//!    `StateStore` and `EventSink` with `TransactionBehavior::Immediate` lease
//!    fencing and `INSERT OR IGNORE` sink idempotency.
//!
//! ---
//!
//! ## Quick Example
//!
//! ```rust
//! use jisr_core::{Cursor, ScopeId, StateStore, TenantKey, Timestamp};
//! use jisr_sqlite::SqliteStore;
//!
//! let store = SqliteStore::open_in_memory()?;
//! assert_eq!(store.schema_version()?, 1);
//! assert!(store.foreign_keys_enabled()?);
//!
//! let tenant = TenantKey::new(ScopeId::owner(), "gmail-primary");
//! let now = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
//!
//! let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
//! rt.block_on(async {
//!     store.put_cursor(&tenant, &Cursor::new("hist-42", now)).await?;
//!     let loaded = store.get_cursor(&tenant).await?;
//!     assert_eq!(loaded.map(|c| c.token), Some("hist-42".to_owned()));
//!     Ok::<(), jisr_core::StoreError>(())
//! })?;
//! # Ok::<(), jisr_core::StoreError>(())
//! ```

mod schema;
pub mod store;

pub use store::SqliteStore;
