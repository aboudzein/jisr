# `opensecond-connector-core`

**Pure zero-I/O connector contracts and canonical signal primitives** — built to be read like an engineering textbook and imported into any async runtime, database, or connector adapter with zero transitive I/O baggage.

## Reading Map (Start Here)

Read the crate in this exact order to understand every contract from first principles:

| Step | File | What it teaches |
| --- | --- | --- |
| 1 | [`src/time.rs`](src/time.rs) | Dependency-free UTC `Timestamp` with civil calendar conversions and ISO-8601 formatting |
| 2 | [`src/tenant.rs`](src/tenant.rs) | Day-one multi-tenant isolation via `ScopeId` (`"owner"`, `"org_..."`) and `TenantKey` |
| 3 | [`src/error.rs`](src/error.rs) | Typed `ConnectorError` with `RetryDirective`, `StoreError`, `SecretError`, and `SinkError` |
| 4 | [`src/manifest.rs`](src/manifest.rs) | Declarative 1-step `ConnectorManifest`, `AuthFlow`, `Capabilities`, and catalog metadata (`category`, `ActionGroupSpec` with `ActionPolicyDefault`, `starter_prompts`) |
| 5 | [`src/signal.rs`](src/signal.rs) | Canonical `SignalEvent`, `SignalKind`, `ExternalIdentity`, and `AttachmentRef` |
| 6 | [`src/sync.rs`](src/sync.rs) | `Cursor`, `SyncBatch`, `PushHint`, `Lease`, `ConnectionHealth`, `ActionRequest`, `ActionReceipt`, and `ConnectionMeta` lifecycle (label, pause, snooze, resource scope) |
| 7 | [`src/discovery.rs`](src/discovery.rs) | Read-only post-connect `DiscoverySummary` (summary line, per-kind counts, sample `DiscoveredResource`s) |
| 8 | [`src/traits.rs`](src/traits.rs) | Boxed-future ports: `IngestConnector`, `ActionConnector`, `DiscoveryConnector`, `StateStore` (incl. `pause_connection` / `resume_connection` / `snooze_connection` / `set_connection_scope`), `SecretStore`, `EventSink` |
| — | [`docs/CONCEPTS.md`](docs/CONCEPTS.md) | First principles: Push vs Pull vs Hybrid Push-Hint + Cursor-Pull, dedupe, fencing leases, OpenSecond Cognition mapping |
| — | [`docs/ADR-001-connector-contracts.md`](docs/ADR-001-connector-contracts.md) | Architectural trade-offs: zero-I/O boundary, boxed futures without proc-macro crates, UTC integer timestamps |

## Zero-I/O Guarantee

`opensecond-connector-core` depends solely on `serde`, `serde_json`, and `thiserror`:
- Zero `tokio`, `async-std`, or executor lock-in.
- Zero database drivers (`rusqlite`, `sqlx`).
- Zero HTTP or network crates.

## Quick Usage

```rust
use opensecond_connector_core::{
    AuthFlow, Capabilities, ConnectorManifest, ExternalIdentity, SignalEvent, SignalKind,
    TenantKey, Timestamp,
};

let manifest = ConnectorManifest::new(
    "slack",
    "Slack",
    "Conversations and channel thread bridge",
    AuthFlow::OAuth2Pkce,
)
.with_capabilities(Capabilities::read_watch())
.with_setup_step("Authorize Slack workspace read scopes");

let tenant = TenantKey::new("org_northwind", "slack-ops");
let ts = Timestamp::from_ymdhms(2026, 12, 6, 10, 0, 0);
let event = SignalEvent::new(
    tenant,
    "slack",
    "T012345",
    "C999:1733479200.000100",
    ts,
    ts,
    SignalKind::Message,
    "Deploy completed cleanly.",
)
.with_thread_key("C999:1733479100.000010")
.with_sender_key("U888");

assert_eq!(
    event.external_identity(),
    ExternalIdentity::new("slack", "T012345", "C999:1733479200.000100")
);
```
