# `jisr-gmail`

Multi-tenant Gmail connector for `jisr`:

- [`jisr_core::IngestConnector`] — initial inbox backfill + `historyId` incremental pulls (`users.history.list`) with `pageToken` continuation, expired-history `404` recovery, `429 Retry-After` handling, recursive `MIME` parsing, and lazy [`jisr_core::AttachmentRef`] descriptors.
- [`jisr_core::WatchConnector`] — managed `Pub/Sub` inbox watch creation/renewal (`users.watch`) and cancellation (`users.stop`).
- `webhook::parse_pubsub_push` — Cloud `Pub/Sub` push payload parser producing untrusted [`jisr_core::PushHint`] doorbells.
- [`jisr_core::ActionConnector`] — pure-Rust `RFC 2822` `MIME` composition with deterministic `Message-ID`s for `send_message`, `reply_thread`, and `create_draft`.
