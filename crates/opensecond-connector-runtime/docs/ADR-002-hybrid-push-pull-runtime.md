# ADR-002: Hybrid Push-Hint + Cursor-Pull Runtime (`opensecond-connector-runtime`)

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** Designing the async Tokio orchestration crate (`crates/opensecond-connector-runtime`).

## Decisions

### 1. Push Hints Never Carry Canonical Event Data Through the Fast Path
Webhook and socket notifications arrive as untrusted `PushHint { tenant, hint_token, received_at_utc }`, which simply calls `sync_once(&hint.tenant)`. Keeping one canonical pull-and-dedupe pipeline eliminates live-vs-backfill schema bugs and survives dropped, reordered, or truncated webhooks automatically.

### 2. Synchronous `std::sync::Mutex` Inside `InMemory*` Stores
`InMemoryStateStore`, `InMemorySecretStore`, and `InMemoryEventSink` use `std::sync::Mutex` in short synchronous critical sections and return `Box::pin(std::future::ready(res))`, never holding a lock guard across `.await`. This keeps `InMemoryStateStore` directly shareable across tasks without requiring async locks (`tokio::sync::Mutex`) inside trait methods.

### 3. Injected `Clock` Trait (`SystemClock` / `ManualClock`)
Backoff delays, `Retry-After` deadlines, lease expiration, and adaptive poll cadences all read time through `Arc<dyn Clock>`. Tests and `examples/walkthrough.rs` run in milliseconds with exact second-level determinism using `ManualClock`, while production builds use `SystemClock`.

### 4. Unconditional Lease Release on Error Paths
`sync_once` separates lease acquisition/cleanup from `sync_with_lease` so store, sink, or connector failures always release the lease before returning, preventing 30-second availability stalls after transient faults.

## Consequences
- `ConnectorRuntime` handles single-shot CLI/serverless runs (`sync_once` / `handle_hint`) and long-lived background workers (`run`) through the exact same state machine.
- Multi-tenant scaling from 1 local SQLite store to N worker pods sharing Postgres requires swapping only the `StateStore`, `SecretStore`, and `EventSink` adapters.
