# Jisr — جسر

> *الجِسر: ما يُوصَل به بين ضفّتين فيُعبر على ثِقة إلى البُنيان*  
> *Jisr* means a sound bridge joining two banks—the full-I/O connector sibling to [`Bunyan` (*بُنيان*)](https://github.com/aboudzein/bunyan), carrying signals from external applications cleanly into agent structures.

**Jisr** is a public Rust 2024 multi-crate workspace for modular connector contracts and hybrid push/pull ingestion. Each crate is written for two readers:

1. **A human studying ingestion and connector systems from first principles** — clean, linear modules explaining push-hint + cursor-pull convergence, commit-after-persist safety, fencing leases, architectural decision records, and runnable simulations.
2. **A systems engineer embedding modular connectors cleanly** — a zero-I/O contracts core (`jisr-core`), an async Tokio orchestration engine (`jisr-runtime`), and multi-tenant persistence adapters scaling from local single-user SQLite (`jisr-sqlite`) to multi-tenant Postgres services.

Read the visual explainer, 6-component architecture deep-dive, and bilingual glossary on the companion site: **[aboudzein.github.io/jisr](https://aboudzein.github.io/jisr/)**

## Modules

| Crate | Status | Focus | Explainer |
| --- | --- | --- | --- |
| [`jisr-core`](crates/jisr-core) | **Live** | Pure zero-I/O contracts: `TenantKey`, `ConnectorManifest`, `SignalEvent`, cursors, leases, health, retry directives, and async ports | [aboudzein.github.io/jisr/architecture/](https://aboudzein.github.io/jisr/architecture/) |
| [`jisr-runtime`](crates/jisr-runtime) | **Live** | Async Tokio ingestion engine: hybrid push-hint + cursor-pull, lease fencing, commit-after-persist dedupe, backoff, `InMemory*` stores & simulation | [aboudzein.github.io/jisr/architecture/](https://aboudzein.github.io/jisr/architecture/) |
| [`jisr-sqlite`](crates/jisr-sqlite) | **Live** | Bundled SQLite adapter (`rusqlite`): WAL mode, versioned `schema_migrations`, multi-tenant `(scope, connection_id)` isolation for `StateStore` & `EventSink` | [aboudzein.github.io/jisr/architecture/](https://aboudzein.github.io/jisr/architecture/) |
| [`jisr-github`](crates/jisr-github) | **Live** | Inbound-only GitHub connector: constant-time `X-Hub-Signature-256` webhook verification + ETag/`If-Modified-Since`/rate-limit-aware REST v3 cursor poller | [aboudzein.github.io/jisr/architecture/](https://aboudzein.github.io/jisr/architecture/) |
| `jisr-postgres` | Planned | Multi-tenant Postgres backend implementing `StateStore`, `SecretStore`, and `EventSink` with row-level tenant isolation | — |
| `jisr-mcp` | Planned | Model Context Protocol connector adapter bridging external MCP servers via `McpOAuth` into canonical `SignalEvent` streams | — |
| `jisr-gmail` | Planned | Gmail History API push-hint + incremental cursor connector with `OAuth2Pkce` onboarding | — |
| `jisr-slack` | Planned | Slack Events API + Conversations history backfill connector | — |
| `jisr-whatsapp` | Planned | WhatsApp bridge connector with `QrCode` pairing and media attachment references | — |
| `jisr-macos` | Planned | Local macOS bridge (Mail, Messages, Calendar, Notes) using `LocalPermission` onboarding | — |
| `jisr-bunyan` | Planned | Zero-glue `EventSink` bridge mapping `SignalEvent` and `ExternalIdentity` into `bunyan-wake` and `bunyan-ground` (`ExternalKey`) | — |

## Human Reading Guide

Every live crate in this workspace follows the same reading path:

1. Start with the bilingual visual explainer at **[aboudzein.github.io/jisr/architecture/](https://aboudzein.github.io/jisr/architecture/)** (or **[العربية](https://aboudzein.github.io/jisr/ar/architecture/)**).
2. **`crates/<name>/README.md`** — scope, module map, and minimal usage snippet.
3. **`crates/<name>/docs/CONCEPTS.md`** — first-principles mechanics, invariants, and where the models break.
4. **`crates/<name>/docs/ADR-*.md`** — why the crate is shaped the way it is and which trade-offs were accepted.
5. **`crates/<name>/src/lib.rs`** — the crate-level tour telling you the exact file order to read from primitives up to the engine.
6. **`crates/jisr-runtime/examples/walkthrough.rs`** — runnable multi-tenant simulation you can trace line by line.

## Quickstart

```bash
# Run all workspace unit, integration, parity, and doc tests
cargo test --workspace

# Run the end-to-end multi-tenant ingestion walkthrough
cargo run -p jisr-runtime --example walkthrough

# Build local API documentation with zero missing-docs warnings
cargo doc --workspace --no-deps --open
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), copyright `aboudzein`.
