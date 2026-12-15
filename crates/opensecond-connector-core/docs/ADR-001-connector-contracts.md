# ADR-001: Pure Zero-I/O Contracts in `opensecond-connector-core`

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** Designing the foundational contract crate (`crates/opensecond-connector-core`) for a multi-crate Rust 2024 ingestion and connector ecosystem.

## Decisions

### 1. Separate Crates (`opensecond-connector-core`, `opensecond-connector-runtime`, `opensecond-connector-sqlite`) Rather Than One Monolithic Crate
Unlike single-pillar math crates where optional storage lives behind Cargo features inside one crate, **OpenSecond Connectors is an I/O connector ecosystem**:
- Connector authors (`opensecond-connector-gmail`, `opensecond-connector-slack`, `opensecond-connector-mcp`, `connectors-macos`) should compile against a tiny, zero-runtime `opensecond-connector-core` contract crate without pulling `tokio` executors or SQLite C toolchains into every connector library.
- Downstream systems (such as `opensecond-cognition` bridges or cloud services using Postgres) can depend on `opensecond-connector-core` + `opensecond-connector-runtime` without compiling `rusqlite`, or depend solely on `opensecond-connector-core` to inspect `SignalEvent` and `ConnectorManifest`.

Splitting `opensecond-connector-core` (pure contracts), `opensecond-connector-runtime` (async orchestration), and `opensecond-connector-sqlite` (bundled SQLite adapter) mirrors the clean dependency DAG:
`opensecond-connector-sqlite` → `opensecond-connector-core` ← `opensecond-connector-runtime`.

### 2. Boxed Futures (`BoxFuture<'a, T>`) Over `async-trait` or RPITIT
Trait methods in `IngestConnector`, `ActionConnector`, `StateStore`, `SecretStore`, and `EventSink` return `Pin<Box<dyn Future<Output = T> + Send + 'a>>` (`BoxFuture<'a, T>`):
- **Why not `async-trait`?** Avoids proc-macro compile overhead and macro-expanded signature noise in rustdoc.
- **Why not raw `async fn` in traits (RPITIT)?** The runtime holds heterogeneous connectors in `HashMap<String, Arc<dyn IngestConnector>>` and accepts `&dyn SecretStore`. Rust's RPITIT traits are not dyn-compatible (`dyn IngestConnector`), whereas explicit `BoxFuture<'a, T>` methods are clean, standard-library-only, and dyn-compatible.

### 3. Multi-Tenancy (`TenantKey { scope, connection_id }`) on Day One
Single-user desktop tools often start without tenant keys and suffer painful schema rewrites when moving to multi-tenant servers. Every record in `opensecond-connector-core` carries `TenantKey`:
- Local single-user deployments pass `TenantKey::owner("gmail-primary")` (`scope = "owner"`).
- Multi-tenant servers pass `TenantKey::new("org_northwind", "slack-ops")`.

Zero special cases separate single-user and multi-tenant persistence layers.

### 4. Dependency-Free Integer UTC `Timestamp`
Timestamps are represented as signed Unix epoch seconds (`Timestamp(i64)`) with built-in proleptic Gregorian `from_ymd` / `from_ymdhms` and ISO-8601 `Display` formatting:
- Avoids forcing `chrono`, `time`, or `jiff` version constraints on connector authors.
- Maps identically to SQLite `INTEGER`, Postgres `BIGINT`, and deterministic `ManualClock` integer ticks in tests.

### 5. Explicit `RetryDirective` on `ConnectorError`
Instead of forcing the runtime to inspect opaque error strings for `"429"` or `"invalid_grant"`, connectors return a typed `RetryDirective` (`RateLimited { retry_after_secs }`, `Transient`, `AuthExpired`, `Fatal`). The runtime obeys provider `Retry-After` windows directly and stops polling expired credentials immediately (`HealthStatus::Down`).

## Known Trade-Offs
- **One heap allocation per async trait call:** Returning `BoxFuture` allocates one small future state machine per `pull`, `emit_batch`, or `StateStore` call. At connector I/O frequencies (network HTTP requests and batched DB writes), one ~100-byte allocation is negligible compared to network/disk latency and dramatically simplifies heterogeneous `Arc<dyn IngestConnector>` registries.
- **Whole-second timestamp precision:** `Timestamp` resolves to 1-second UTC granularity. Sub-second ordering within a batch relies on slice order returned by the connector and the upstream provider's native sequence token stored inside `Cursor::token`.
