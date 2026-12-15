# GitHub Ingestion Mechanics (`opensecond-connector-github`)

`opensecond-connector-github` bridges GitHub repositories and notifications into canonical `SignalEvent` streams while preserving OpenSecond Connectors's core invariants: inbound-only isolation, deterministic deduplication across push and pull, and zero unguarded quota burn.

---

## 1. Hybrid Push (Webhook) + Pull (REST v3) Convergence

GitHub events can arrive through two complementary channels:

1. **Webhook Push (`X-Hub-Signature-256`):**
   - `verify_signature_256` computes HMAC-SHA256 over raw body bytes using `hmac` + `sha2` and compares digests with `subtle::ConstantTimeEq` **before** deserializing JSON.
   - `parse_webhook_event` normalizes `issues`, `issue_comment`, `pull_request`, `pull_request_review`, `check_run`, and `workflow_run` into canonical `SignalEvent` items plus an untrusted `PushHint` for `ConnectorRuntime::handle_hint`.
   - `ingest_webhook` supports immediate webhook ingestion into `EventSink` + `StateStore::mark_seen` using OpenSecond Connectors's commit-after-persist order (`emit_batch` first, `mark_seen` second).
2. **REST API v3 Pull (`IngestConnector::pull`):**
   - Polls enabled streams per repository (`issues`, `pulls`, `issue_comments`) and account (`notifications`) using strictly read-only HTTP `GET` requests.
   - Shares the exact same `normalize.rs` mappers as webhooks so both channels produce identical `ExternalIdentity { source: "github", account: "<owner>/<repo>", external_id }` keys.
   - Delivery-specific metadata (`X-GitHub-Delivery`, webhook `action`) stays in `headers` and `metadata`, never in `external_id`, so overlapping webhook and poll deliveries deduplicate automatically.

---

## 2. Deterministic Revision Keys (`external_id` and `thread_key`)

Because GitHub issues, pull requests, comments, reviews, check runs, and workflow runs change state over time (`open` → `closed`, draft → ready, queued → completed), mutating an item in-place should surface new revisions without re-emitting identical replays:

| Event / Stream | `SignalKind` | `external_id` | `thread_key` |
| --- | --- | --- | --- |
| `issues` | `Task` | `issue:{number}@{updated_unix}` | `{owner}/{repo}#{number}` |
| `issue_comment` | `Message` | `issue_comment:{id}@{updated_unix}` | `{owner}/{repo}#{issue_number}` |
| `pull_request` | `Task` | `pr:{number}@{updated_unix}` | `{owner}/{repo}#{number}` |
| `pull_request_review` | `Message` | `pr_review:{id}@{submitted_unix}` | `{owner}/{repo}#{pr_number}` |
| `check_run` | `Status` | `check_run:{id}:{status}:{conclusion}@{ts}` | `{owner}/{repo}#{pr}` or `{repo}@commit:{sha}` |
| `workflow_run` | `Status` | `workflow_run:{id}:{status}:{conclusion}@{ts}` | `{owner}/{repo}#{pr}` or `{repo}@workflow:{id}` |
| `notifications` | `Task`/`Message`/`Status` | `notification:{id}@{updated_unix}` | `{owner}/{repo}#{number}` or `{repo}@notification:{id}` |

---

## 3. Conditional Caching & Watermark Checkpoints (`GitHubCursor`)

`GitHubCursor` serializes a versioned (`version: 1`) per-stream checkpoint JSON inside `opensecond_connector_core::Cursor::token`:

- **`etag` & `last_modified`:** Sent on page 1 via `If-None-Match` and `If-Modified-Since`. A `304 Not Modified` response consumes zero primary quota (per GitHub REST docs) and emits zero events while preserving `since_utc`.
- **`since_utc`:** High-water timestamp updated only after a stream's active page sweep finishes. Passed as `&since=<ISO-8601>` to `/issues`, `/issues/comments`, and `/notifications`. Because `/pulls` does not accept `since`, `/pulls` sorts by `updated desc` and stops early once `updated_at < since_utc`.
- **`pending_page`:** When GitHub returns `Link: <...>; rel="next"`, `pending_page` saves the next `page` number and the snapshot `query_since_utc` so `ConnectorRuntime::sync_once` iterates remaining pages cleanly with `has_more = true`.

---

## 4. Primary, Secondary, and Proactive Rate Limits

GitHub reports throttling across three distinct patterns handled in `src/rate_limit.rs` and `src/connector.rs`:

1. **`429 Too Many Requests`** → `RetryDirective::RateLimited { retry_after_secs }` honoring `Retry-After` (delta seconds or HTTP date) or `X-RateLimit-Reset`.
2. **`403 Forbidden` with `Retry-After` or `X-RateLimit-Remaining: 0`** → `RetryDirective::RateLimited` (distinct from genuine `403` permission errors, which map to `RetryDirective::AuthExpired`).
3. **Proactive `rate_limit_floor`:** When a `200 OK` or `304 Not Modified` response arrives with `X-RateLimit-Remaining <= rate_limit_floor`, `GitHubCursor::rate_limit_reset_utc` persists the reset timestamp so subsequent pulls defer immediately without issuing wasted HTTP calls until reset.

---

## 5. Where These Guarantees Break

1. **REST backfill gap for `check_run`, `workflow_run`, and `pull_request_review`:** Currently REST polling covers `/issues`, `/pulls`, `/issues/comments`, and `/notifications`, while `check_run`, `workflow_run`, and `pull_request_review` arrive via webhooks. Adding REST endpoints for reviews and workflow runs is a clean additive extension inside `connector.rs`.
2. **Whole-second `Timestamp` boundaries:** `opensecond_connector_core::Timestamp` has 1-second UTC granularity; GitHub endpoints return inclusive `since` filtering (`>= since`). Two updates within the same second remain safe because `since` is inclusive and `StateStore::is_duplicate` filters already-seen items.
3. **Multi-stream partial failure within one `pull`:** If `issues` succeeds and `pulls` fails transiently mid-`pull`, `pull` returns `Err(ConnectorError::transient(...))` before advancing `Cursor`, so the next sync cleanly retries and relies on `StateStore::is_duplicate` for any overlapping records.
