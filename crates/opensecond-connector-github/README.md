# `opensecond-connector-github`

**Inbound-only GitHub connector** implementing `opensecond_connector_core::IngestConnector` with constant-time `X-Hub-Signature-256` webhook verification and ETag/rate-limit-aware GitHub REST API v3 cursor polling.

## Reading Map (Start Here)

| Step | File | What it teaches |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed `GitHubError`, `WebhookError`, and `WebhookIngestError` |
| 2 | [`src/time.rs`](src/time.rs) | RFC 3339 / ISO-8601 UTC parser (`parse_iso8601_utc`) and `GitHubClock` |
| 3 | [`src/config.rs`](src/config.rs) | `github_manifest`, `RepoRef`, `GitHubTargetConfig`, and `GitHubConnectorConfig` |
| 4 | [`src/normalize.rs`](src/normalize.rs) | Shared canonical normalization across webhook push and REST pull streams |
| 5 | [`src/webhook.rs`](src/webhook.rs) | Constant-time `verify_signature_256`, `verify_and_parse_webhook`, and `ingest_webhook` |
| 6 | [`src/cursor.rs`](src/cursor.rs) | Multi-stream `GitHubCursor` checkpoint codec (`ETag`, `Last-Modified`, `since`, `pending_page`) |
| 7 | [`src/rate_limit.rs`](src/rate_limit.rs) | `Retry-After`, `X-RateLimit-*`, `Link` pagination parsing, and HTTP error classification |
| 8 | [`src/connector.rs`](src/connector.rs) | `GitHubConnector` implementing `IngestConnector` (`pull` and `health_check`) |
| — | [`docs/CONCEPTS.md`](docs/CONCEPTS.md) | Hybrid webhook + REST convergence, conditional GETs, rate limits, and failure boundaries |
| — | [`docs/ADR-004-github-connector.md`](docs/ADR-004-github-connector.md) | Architecture decisions: inbound-only isolation, `Cursor` checkpoints, and deterministic IDs |
| — | [`tests/github_integration.rs`](tests/github_integration.rs) | Offline `wiremock` + `ConnectorRuntime` + `SqliteStore` WAL recovery integration suite |

## Quick Usage

```rust
use opensecond_connector_core::{SignalKind, TenantKey, Timestamp};
use opensecond_connector_github::{
    WebhookHeaders, WebhookOutcome, compute_signature_256, verify_and_parse_webhook,
};

let tenant = TenantKey::owner("github-acme");
let secret = b"test-webhook-secret";
let now = Timestamp::from_ymdhms(2026, 12, 6, 12, 0, 0);

let payload = br#"{
  "action": "opened",
  "issue": {
    "id": 1001,
    "number": 42,
    "title": "Add ETag support",
    "body": "Respect 304 Not Modified",
    "state": "open",
    "html_url": "https://github.com/acme-org/widget-api/issues/42",
    "user": { "login": "alice-dev" },
    "labels": [{ "name": "enhancement" }],
    "created_at": "2026-12-06T12:00:00Z",
    "updated_at": "2026-12-06T12:00:00Z"
  },
  "repository": { "full_name": "acme-org/widget-api" },
  "sender": { "login": "alice-dev" }
}"#;

let signature = compute_signature_256(secret, payload)?;
let headers = WebhookHeaders::new(Some("issues"), Some(&signature), Some("deliv-42"));

if let WebhookOutcome::Signal { event, .. } =
    verify_and_parse_webhook(secret, &tenant, headers, payload, now)?
{
    assert_eq!(event.kind, SignalKind::Task);
    assert_eq!(event.account, "acme-org/widget-api");
}
# Ok::<(), opensecond_connector_github::WebhookError>(())
```
