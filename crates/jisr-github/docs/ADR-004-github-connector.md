# ADR-004: Inbound-Only Hybrid GitHub Connector (`jisr-github`)

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** Implementing the first production external connector crate (`crates/jisr-github`) over `jisr-core` so downstream host plugins can bridge GitHub repositories and webhooks safely.

## Decisions

### 1. Strictly Inbound-Only Boundary (No `ActionConnector`, Only HTTP `GET`)
`jisr-github` implements **only** `jisr_core::IngestConnector` and advertises `Capabilities::read_watch()` (`read: true, watch: true, act: false`):
- Zero HTTP `POST`, `PUT`, `PATCH`, or `DELETE` calls exist anywhere in the crate.
- Read-only tokens (`github_token`) suffice in `SecretStore`, keeping blast radius minimal for agent pipelines.

### 2. Depend Only on `jisr-core` in `[dependencies]`
Matching ADR-001's clean dependency DAG, `jisr-github` depends on `jisr-core` (plus `reqwest` with `rustls`, `hmac`, `sha2`, `subtle`, `hex`, `httpdate`, `serde`, `serde_json`, `thiserror`) and keeps `jisr-runtime` and `jisr-sqlite` strictly in `[dev-dependencies]`:
- Any consumer can embed `GitHubConnector` directly into custom async runners or pair it with `JisrRuntime` + `SqliteStore` without circular crate dependencies.
- `GitHubClock` mirrors `jisr_runtime::Clock` without forcing a runtime dependency on `jisr-runtime`.

### 3. Constant-Time HMAC-SHA256 Verification Before JSON Parsing
`verify_and_parse_webhook` always validates `X-Hub-Signature-256` against raw request bytes using `subtle::ConstantTimeEq` before invoking `serde_json::from_slice`:
- Rejects forged, malformed, or missing signatures before allocating JSON AST structures.
- Keeps untrusted payload parsing off the cryptographic verification hot path.

### 4. Versioned JSON `GitHubCursor` Inside `Cursor::token`
Rather than altering `jisr-core::StateStore` with provider-specific SQL columns for `ETag` or `Last-Modified`, `GitHubCursor` serializes a versioned (`version = 1`) multi-stream JSON state inside `Cursor::token`:
- Preserves 100% compatibility with `InMemoryStateStore`, `SqliteStore`, and future Postgres stores with zero schema changes.
- Tracks per-stream `etag`, `last_modified`, `since_utc`, `pending_page`, and global `rate_limit_reset_utc` atomically under `JisrRuntime`'s commit-after-persist checkpoint.

### 5. Shared Normalization Across Push and Pull Without Delivery IDs in `ExternalIdentity`
Both `webhook.rs` and `connector.rs` call `normalize.rs` helpers that stamp `account = owner/repo` (lowercased) and `external_id = "<kind>:<id>@<updated_unix>"`:
- `X-GitHub-Delivery` is stored in `headers["github_delivery"]`, never in `external_id`.
- Overlapping webhook pushes, webhook retries, and REST backfills converge cleanly in `StateStore::is_duplicate` and `SqliteStore`'s unique index.

## Known Trade-Offs
- **Local `tokio` executor required by `reqwest`:** Unlike zero-I/O `jisr-core`, `jisr-github` uses `reqwest` (with `rustls` and `http2`) for production HTTP transport; HTTP client timeouts default to `15s`, safely below `jisr-runtime`'s default `30s` lease TTL.
- **`GitHubTargetConfig` bool flags:** Exposing flat boolean flags (`poll_issues`, `poll_pulls`, `poll_issue_comments`, `poll_notifications`) keeps builder ergonomics simple at the cost of one `#[expect(clippy::struct_excessive_bools)]` annotation.
