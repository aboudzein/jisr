# OpenSecond Connectors

> The connector layer of [OpenSecond](https://github.com/opensecond/opensecond), a bridge joining two banks: the full-I/O sibling to [OpenSecond Cognition](https://github.com/opensecond/cognition), carrying signals from external applications cleanly into agent structures.

**OpenSecond Connectors** is a public Rust 2024 multi-crate workspace for modular connector contracts and hybrid push/pull ingestion. Each crate is written for two readers:

1. **A human studying ingestion and connector systems from first principles** — clean, linear modules explaining push-hint + cursor-pull convergence, commit-after-persist safety, fencing leases, architectural decision records, and runnable simulations.
2. **A systems engineer embedding modular connectors cleanly** — a zero-I/O contracts core (`opensecond-connector-core`), an async Tokio orchestration engine (`opensecond-connector-runtime`), and multi-tenant persistence adapters scaling from local single-user SQLite (`opensecond-connector-sqlite`) to multi-tenant Postgres services.

Read the visual explainer, 6-component architecture deep-dive, and glossary on the OpenSecond explainer site: **[opensecond.github.io/connectors/](https://opensecond.github.io/connectors/)**

## Modules

| Crate | Status | Focus | Explainer |
| --- | --- | --- | --- |
| [`opensecond-connector-core`](crates/opensecond-connector-core) | **Live** | Pure zero-I/O contracts: `TenantKey`, `ConnectorManifest`, `SignalEvent`, cursors, leases, health, retry directives, and async ports | [opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/) |
| [`opensecond-connector-runtime`](crates/opensecond-connector-runtime) | **Live** | Async Tokio ingestion engine: hybrid push-hint + cursor-pull, lease fencing, commit-after-persist dedupe, backoff, `InMemory*` stores & simulation | [opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/) |
| [`opensecond-connector-sqlite`](crates/opensecond-connector-sqlite) | **Live** | Bundled SQLite adapter (`rusqlite`): WAL mode, versioned `schema_migrations`, multi-tenant `(scope, connection_id)` isolation for `StateStore` & `EventSink` | [opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/) |
| [`opensecond-connector-github`](crates/opensecond-connector-github) | **Live** | Inbound-only GitHub connector: constant-time `X-Hub-Signature-256` webhook verification + ETag/`If-Modified-Since`/rate-limit-aware REST v3 cursor poller | [opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/) |
| [`opensecond-connector-postgres`](crates/opensecond-connector-postgres) | **Live** | Multi-tenant Postgres backend (`sqlx`) with isolated schema migrations, `FOR UPDATE SKIP LOCKED` leases, `EventSink`, and `OAuthTokenStore` | [opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/) |
| [`opensecond-connector-oauth`](crates/opensecond-connector-oauth) | **Live** | OAuth 2.0 PKCE + token lifecycle manager, AES-256-GCM envelope cipher, single-flight refresh locking, and scope narrowing | — |
| [`opensecond-connector-gmail`](crates/opensecond-connector-gmail) | **Live** | Gmail History API + Pub/Sub push-hint connector with 404 backfill recovery, watch renewal, and RFC 2822 send/reply actions | — |
| [`opensecond-connector-google-calendar`](crates/opensecond-connector-google-calendar) | **Live** | Google Calendar `syncToken` incremental connector with 410 resync recovery and event create/update/cancel actions | — |
| [`opensecond-connector-outlook`](crates/opensecond-connector-outlook) | **Live** | Microsoft Graph Mail/Calendar delta connector with subscription `clientState` validation, upload sessions, and idempotent draft/send | — |
| [`opensecond-connector-slack`](crates/opensecond-connector-slack) | **Live** | Slack Events API HMAC-SHA256 webhook verification, Conversations history/replies backfill, and `chat.postMessage` actions | — |
| [`opensecond-connector-google-drive`](crates/opensecond-connector-google-drive) | **Live** | Google Drive Changes API connector with folder scopes, page-token reset, read/export, idempotent doc create/update, share and trash actions, and folder discovery | — |
| [`opensecond-connector-imap`](crates/opensecond-connector-imap) | **Live** | App-password IMAP/SMTP email (Gmail, iCloud Mail, Fastmail, custom hosts) with `UIDVALIDITY`-aware folder cursors, TLS-only transport, idempotent drafts, and send | — |
| [`opensecond-connector-mcp`](crates/opensecond-connector-mcp) | **Live** | Streamable HTTP MCP client connector with `Mcp-Session-Id` handshake, auto-reinit, schema-cached `tools/list`, SSE parsing, and `tools/call` | — |
| `connectors-whatsapp` | Planned | WhatsApp bridge connector with `QrCode` pairing and media attachment references | — |
| `connectors-macos` | Planned | Local macOS bridge (Mail, Messages, Calendar, Notes) using `LocalPermission` onboarding | — |
| `opensecond-connector-cognition` | Planned | Zero-glue `EventSink` bridge mapping `SignalEvent` and `ExternalIdentity` into `opensecond-wake` and `opensecond-ground` (`ExternalKey`) | — |

## Human Reading Guide

Every live crate in this workspace follows the same reading path:

1. Start with the visual explainer at **[opensecond.github.io/connectors/architecture/](https://opensecond.github.io/connectors/architecture/)**.
2. **`crates/<name>/README.md`** — scope, module map, and minimal usage snippet.
3. **`crates/<name>/docs/CONCEPTS.md`** — first-principles mechanics, invariants, and where the models break.
4. **`crates/<name>/docs/ADR-*.md`** — why the crate is shaped the way it is and which trade-offs were accepted.
5. **`crates/<name>/src/lib.rs`** — the crate-level tour telling you the exact file order to read from primitives up to the engine.
6. **`crates/opensecond-connector-runtime/examples/walkthrough.rs`** — runnable multi-tenant simulation you can trace line by line.

## Quickstart

```bash
# Run all workspace unit, integration, parity, and doc tests
cargo test --workspace

# Run the end-to-end multi-tenant ingestion walkthrough
cargo run -p opensecond-connector-runtime --example walkthrough

# Build local API documentation with zero missing-docs warnings
cargo doc --workspace --no-deps --open
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), copyright `aboudzein`.
