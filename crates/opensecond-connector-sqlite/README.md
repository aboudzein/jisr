# `opensecond-connector-sqlite`

**Bundled SQLite persistence adapter** implementing `opensecond_connector_core::StateStore` and `opensecond_connector_core::EventSink` with WAL mode, `foreign_keys = ON`, versioned `schema_migrations`, and multi-tenant `(scope, connection_id)` isolation.

## Reading Map (Start Here)

| Step | File | What it teaches |
| --- | --- | --- |
| 1 | [`src/schema.rs`](src/schema.rs) | WAL pragmas, `schema_migrations`, and tables (`connector_cursors`, `connector_dedupe`, `connector_leases`, `connector_health`, `connector_events`) |
| 2 | [`src/store.rs`](src/store.rs) | `SqliteStore` transaction-safe `StateStore` & idempotent `EventSink` implementations |
| — | [`docs/ADR-003-sqlite-backend.md`](docs/ADR-003-sqlite-backend.md) | WAL trade-offs, fencing token persistence, composite tenant keys, and bundled `rusqlite` |
| — | [`tests/sqlite_parity.rs`](tests/sqlite_parity.rs) | Full parity suite against `InMemoryStateStore` + crash-before-cursor recovery across reopen |

## Quick Usage

```rust
use std::sync::Arc;
use opensecond_connector_core::{Cursor, StateStore, TenantKey, Timestamp};
use opensecond_connector_sqlite::SqliteStore;

let store = Arc::new(SqliteStore::open_in_memory()?);
let tenant = TenantKey::owner("gmail-primary");
let now = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);

let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
rt.block_on(async {
    store.put_cursor(&tenant, &Cursor::new("hist-100", now)).await?;
    assert_eq!(
        store.get_cursor(&tenant).await?.map(|c| c.token),
        Some("hist-100".to_owned())
    );
    Ok::<(), opensecond_connector_core::StoreError>(())
})?;
# Ok::<(), opensecond_connector_core::StoreError>(())
```
