# Ingestion & Connector First Principles

`opensecond-connector-core` models the invariants common to every reliable external application bridge—from local personal Mail/Messages daemons to multi-tenant SaaS webhooks.

---

## 1. Push vs. Pull vs. Hybrid Push-Hint + Cursor-Pull

External providers offer two broken extremes if used naively in isolation:

1. **Pure Push (Webhooks / Sockets):** Low latency, *until* a webhook arrives out of order, gets dropped during a deploy, exceeds payload size limits, or expires while your service is offline. Treating webhook bodies as the canonical ledger forces you to reconcile missed gaps manually.
2. **Pure Pull (Fixed Polling):** Simple and resilient to missed notifications, *until* you either burn API rate limits polling idle accounts every 5 seconds or make users wait minutes for a newly arrived message.

**OpenSecond Connectors's pattern — Hybrid Push-Hint + Cursor-Pull:**
- Treat incoming webhooks, WebSocket ticks, and OS notifications as an **untrusted doorbell (`PushHint`)**, never as the authoritative data stream.
- A `PushHint` simply wakes the sync loop immediately for that `TenantKey`.
- Every actual data transfer runs through one idempotent path: `IngestConnector::pull(tenant, durable_cursor, secrets)`.
- Meanwhile, an adaptive background pull interval recovers silently whenever push notifications drop, expire, or arrive while a worker is restarting.

Because push and pull share **one** cursor-pull code path, you eliminate drift between "live path" and "backfill path" parsers.

---

## 2. Functional Core / Imperative Shell

`opensecond-connector-core` draws a hard compiler boundary between **what a connector contract means** and **how I/O executes**:

- **Pure contracts (`opensecond-connector-core`):** Data schemas (`SignalEvent`, `Cursor`, `Lease`, `ConnectionHealth`, `ConnectorManifest`), validation rules, retry classification (`RetryDirective`), and async trait boundaries (`IngestConnector`, `StateStore`, `SecretStore`, `EventSink`). Zero network, zero filesystem, zero `tokio`.
- **Imperative orchestration (`opensecond-connector-runtime`):** Leases, timers, exponential backoff, `Retry-After` compliance, page loops, and shutdown.
- **Persistence adapters (`opensecond-connector-sqlite`, future `opensecond-connector-postgres`):** SQLite WAL or Postgres ACID transactions implementing `StateStore` and `EventSink`.

This keeps domain types trivially serializable, unit-testable in milliseconds, and embeddable inside `opensecond-cognition`-style libraries without dragging runtime dependencies upstream.

---

## 3. At-Least-Once Delivery → Effectively-Once Sinks

Distributed ingestion across two independent systems (external API + local sink) cannot achieve true atomic two-phase commit with third-party SaaS providers. Instead, OpenSecond Connectors enforces strict **commit-after-persist** ordering:

```
1. pull(cursor_k)        ──▶  batch = [e1, e2], cursor_{k+1}
2. filter duplicates     ──▶  check within-batch set + StateStore::is_duplicate
3. EventSink::emit_batch ──▶  durable delivery downstream
4. StateStore::mark_seen ──▶  record (source, account, external_id)
5. StateStore::put_cursor──▶  advance cursor_k -> cursor_{k+1}
```

Consider a process crash between **Step 3** (`emit_batch` succeeded) and **Step 5** (`put_cursor` has not committed):
- On restart, the runtime still reads `cursor_k`.
- It re-pulls `[e1, e2]` from the upstream provider (at-least-once upstream replay).
- **Step 2** detects `(source, account, external_id)` in `StateStore::is_duplicate` (and sinks like `opensecond-connector-sqlite` also enforce a `UNIQUE` index on `(scope, connection_id, source, account, external_id)`).
- **Step 3** is skipped when all events are duplicates (`emit_batch` is never called with an empty slice), **Step 5** commits `cursor_{k+1}`, and downstream receives **zero duplicate events**.

*(Notice what happens if `put_cursor` ran BEFORE `emit_batch`: a crash between them would permanently skip `[e1, e2]`!)*

---

## 4. Multi-Tenant Leases & Fencing Tokens

When multiple worker replicas run concurrently—or when a slow worker stalls across a garbage-collection pause or network hang—two workers might try to pull and overwrite `cursor` for the same `TenantKey`.

`StateStore` mitigates this via **`Lease` with a strictly monotonic `fencing_token`**:
1. Before pulling, a worker calls `acquire_lease(tenant, worker_id, now, ttl)`.
2. If an active lease exists (`expires_at_utc > now`), acquisition returns `Ok(None)` and the second worker yields immediately (`SyncOutcome::LeaseBusy`).
3. If the previous lease expired (`expires_at_utc <= now`), a new worker acquires the lease with `fencing_token = previous + 1`.
4. Any stalled former worker calling `renew_lease` with its old `fencing_token` receives `StoreError::LeaseLost`.

---

## 5. Declarative 1-Step Connector Manifests

Every connector describes itself via `ConnectorManifest`:
- `auth_flow`: `OAuth2Pkce`, `McpOAuth`, `QrCode`, `ApiKey`, or `LocalPermission`.
- `setup_steps`: clear operator-facing instructions.
- `capabilities`: orthogonal `{ read, watch, act }` flags.

Host apps render unified setup cards from `ConnectorManifest` rather than hardcoding provider wizards.

---

## 6. Mapping Cleanly to `OpenSecond Cognition`

`SignalEvent` and `ExternalIdentity` are shaped so a downstream bridge (`opensecond-connector-cognition`) maps directly with zero structural mismatch:
- `ExternalIdentity { source, account, external_id }` → `opensecond-ground` `ExternalKey` provenance key.
- `tenant`, `thread_key`, `sender_key`, `occurred_at_utc`, `kind`, and `body` → `opensecond-wake` correlation and event envelopes.

---

## 7. Where These Models Break

Honesty about edge cases prevents silent data corruption:

1. **Non-idempotent downstream sinks on crash between Step 3 and Step 4:** If `emit_batch` succeeds to a non-idempotent HTTP webhook, and the runtime crashes *before* `mark_seen` commits, replaying `cursor_k` will re-emit that single batch. Durable `EventSink` implementations (such as `opensecond-connector-sqlite` and `opensecond-connector-postgres`) pair `UNIQUE(scope, connection_id, source, account, external_id)` constraints with `mark_seen` so duplicates remain harmless.
2. **Providers without immutable incremental cursors:** Some legacy APIs use offset pagination or non-monotonic timestamps where items inserted concurrently shift page boundaries. Connectors for those APIs must apply an overlap lookback window and rely on `ExternalIdentity` deduplication across pages.
3. **Mutable upstream entities (edits/deletes):** `ExternalIdentity` deduplicates identical deliveries of an item ID. If an upstream system mutates an item in-place (e.g., an edited calendar event) and you want revisions emitted downstream, the connector must version `external_id` (for example `"evt-42@v3"`) or emit distinct revision events.
4. **Lease clock skew across machines:** Multi-node deployments using Postgres or remote stores should anchor lease expiration to **database server time** (`NOW()`) inside the store rather than mixing unsynchronized worker wall clocks.
