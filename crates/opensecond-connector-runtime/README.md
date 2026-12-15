# `opensecond-connector-runtime`

**Async Tokio ingestion engine** — turns `opensecond-connector-core`'s pure contracts into a multi-tenant, lease-fenced, crash-safe hybrid push/pull pipeline.

## Reading Map (Start Here)

| Step | File | What it teaches |
| --- | --- | --- |
| 1 | [`src/clock.rs`](src/clock.rs) | `Clock` abstraction, `SystemClock`, and deterministic `ManualClock` |
| 2 | [`src/backoff.rs`](src/backoff.rs) | Exponential backoff, `429 Retry-After` honoring, and `AuthExpired` halt rules |
| 3 | [`src/config.rs`](src/config.rs) | `RuntimeConfig` and `ConnectionBinding` |
| 4 | [`src/memory.rs`](src/memory.rs) | `InMemoryStateStore`, `InMemorySecretStore`, `InMemoryEventSink`, and `MockConnector` |
| 5 | [`src/engine.rs`](src/engine.rs) | `ConnectorRuntime` orchestration: leases, deduplication, commit-after-persist, `check_now`, `run` |
| — | [`docs/CONCEPTS.md`](docs/CONCEPTS.md) | Runtime architecture, adaptive polling, crash recovery invariants, and failure boundaries |
| — | [`docs/ADR-002-hybrid-push-pull-runtime.md`](docs/ADR-002-hybrid-push-pull-runtime.md) | Why push hints only wake pulls, lease release guarantees, and clock injection |
| — | [`examples/walkthrough.rs`](examples/walkthrough.rs) | Runnable 6-scenario multi-tenant simulation |

## Run the Simulation

```bash
cargo run -p opensecond-connector-runtime --example walkthrough
```
