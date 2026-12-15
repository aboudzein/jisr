# Runtime Mechanics & Hybrid Push/Pull Convergence

`opensecond-connector-runtime` is the imperative shell around `opensecond-connector-core`. It owns concurrency, worker leases, retry timing, and durable checkpoint ordering without baking in any specific database or upstream provider.

---

## 1. Hybrid Execution Flow (`sync_once`)

Every `handle_hint(&PushHint)` and every background fallback poll converges on **one** function (`ConnectorRuntime::sync_once`):

1. **Binding & enablement check:** Disabled connections transition health cleanly to `HealthStatus::Off` (`SyncOutcome::Disabled`).
2. **Health & retry gate:**
   - `HealthStatus::Down` connections never thrash upstream APIs (`SyncOutcome::Deferred`). Automated sync resumes only after `check_now(tenant)` succeeds or an operator resets credentials.
   - `HealthStatus::Warn` connections honor `next_retry_at_utc` (`Retry-After` or exponential backoff) before attempting another lease.
3. **Exclusive lease acquisition:** Acquires `(tenant, worker_id, fencing_token)` via `StateStore::acquire_lease`. If another replica holds an unexpired lease, the runtime returns `SyncOutcome::LeaseBusy` immediately without hitting the upstream provider.
4. **Paginated pull loop:** Pulls up to `max_pages_per_sync` pages while `SyncBatch::has_more` is `true`, renewing the lease between pages.
5. **Commit-after-persist ordering:**
   - Validates each event and verifies `event.tenant == *tenant` (preventing cross-tenant data bleed).
   - Filters both intra-page duplicates and persistent `StateStore::is_duplicate` hits.
   - Delivers unique events via `EventSink::emit_batch`.
   - Marks delivered `ExternalIdentity` keys via `StateStore::mark_seen`.
   - Commits `StateStore::put_cursor` **last**.
6. **Guaranteed lease release:** Releases the worker lease unconditionally after `sync_with_lease` completes or errors.

---

## 2. Adaptive Polling Fallback (`run`)

Even when push notifications (`PushHint`) work 99% of the time, providers drop webhooks, laptops sleep, and WebSockets disconnect. `ConnectorRuntime::run` pairs immediate hint wakeups with an adaptive fallback schedule per tenant:
- Active tenants (`emitted > 0`) poll every `poll_interval_secs`.
- After `empty_polls_before_idle` consecutive zero-event pulls, polling backs off to `idle_poll_interval_secs` until either a new `PushHint` or a non-empty pull wakes the tenant back up.

---

## 3. Where These Guarantees Break

1. **Long-running `pull` exceeding `lease_ttl_secs`:** `ConnectorRuntime` renews leases between pages, not mid-HTTP-request. Connectors should configure per-request HTTP timeouts strictly shorter than `lease_ttl_secs` (for example, 10s request timeout vs 30s lease TTL).
2. **`run()` connection set snapshot:** `init_schedules` seeds active schedules when `run()` begins; dynamically added connections after `run()` starts are picked up on the next tick via `bindings` read locks, while `set_connection_enabled` takes effect immediately.
