# ADR-003: Bundled SQLite Persistence Adapter (`opensecond-connector-sqlite`)

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** Designing the embedded single-file SQLite adapter (`crates/opensecond-connector-sqlite`) implementing both `StateStore` and `EventSink`.

## Decisions

### 1. `rusqlite` with `bundled` SQLite
`opensecond-connector-sqlite` enables `rusqlite`'s `bundled` feature so compiling `cargo test` or shipping desktop binaries never breaks due to missing or ancient system `libsqlite3` shared libraries.

### 2. WAL Mode + `busy_timeout = 5000` + `foreign_keys = ON`
Opening any `SqliteStore` immediately runs:
- `PRAGMA foreign_keys = ON;`
- `PRAGMA busy_timeout = 5000;`
- `PRAGMA journal_mode = WAL;`
- `PRAGMA synchronous = NORMAL;`

WAL allows concurrent readers alongside a single writer without reader starvation while maintaining crash durability under `synchronous = NORMAL`.

### 3. Multi-Tenant `(scope, connection_id)` Keys Across All Five Tables
Every table (`connector_cursors`, `connector_dedupe`, `connector_leases`, `connector_health`, `connector_events`) includes `(scope, connection_id)` as the leading key prefix. Single-user desktop deployments (`scope = "owner"`) and multi-tenant integrations (`scope = "org_northwind"`) use the exact same schema and indexes.

### 4. Persistent Monotonic `fencing_token` in `connector_leases`
Calling `release_lease` updates `owner_id = NULL, expires_at_utc = 0` rather than deleting the row in `connector_leases`. Preserving `fencing_token` ensures fencing epochs remain strictly monotonic even after a lease is cleanly released or the SQLite database file is closed and reopened.

### 5. Explicit `schema_migrations` Tracking
Migrations run atomically inside individual SQLite transactions and record `(version, name, applied_at)` in `schema_migrations`. Reopening an existing database skips already-applied versions idempotently.

## Known Trade-Offs
- **Single-writer lock inside `SqliteStore` (`Mutex<Connection>`):** SQLite serializes writes at the file level anyway; wrapping `Connection` in `std::sync::Mutex` and dropping the lock inside synchronous helpers before returning `Box::pin(std::future::ready(...))` guarantees `Send + Sync` safety with zero `.await` lock-holding hazards. High-concurrency distributed services should use the future `opensecond-connector-postgres` adapter.
