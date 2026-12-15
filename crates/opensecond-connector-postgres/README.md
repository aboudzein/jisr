# `opensecond-connector-postgres`

Multi-pod `PostgreSQL` persistence adapter for `connectors`, implementing:

- [`opensecond_connector_core::StateStore`] — cursors (including `put_cursor_fenced`), deduplication (`ON CONFLICT DO NOTHING`), non-blocking `FOR UPDATE SKIP LOCKED` worker leases with monotonic fencing tokens, connection health, push-watch lifecycle state, idempotent outbound action receipts, and multi-tenant connection registry metadata.
- [`opensecond_connector_core::EventSink`] — commit-after-persist canonical `SignalEvent` storage with unique external-identity conflict suppression.
- [`opensecond_connector_oauth::OAuthTokenStore`] — schema-isolated sealed `OAuth` token storage and `FOR UPDATE SKIP LOCKED` single-flight refresh locks.

## Schema Isolation

Configure `PostgresConfig::new().with_schema("your_schema")` to isolate all `connector_*` tables and migrations inside a dedicated `PostgreSQL` schema without colliding with existing application tables.
